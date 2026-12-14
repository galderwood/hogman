package certaudit

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/join/internal/penapi"
	"github.com/galderwood/hogman/core/join/internal/state"
)

// ctLogEntry matches the fields returned by crt.sh's ?output=json endpoint.
type ctLogEntry struct {
	ID           int64  `json:"id"`
	IssuerName   string `json:"issuer_name"`
	CommonName   string `json:"common_name"`
	NameValue    string `json:"name_value"`
	NotBefore    string `json:"not_before"`
	NotAfter     string `json:"not_after"`
	SerialNumber string `json:"serial_number"`
}

func ctCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 3 {
		return errors.New("stopped after 3 redirects")
	}
	if !strings.EqualFold(req.URL.Scheme, "https") {
		return errors.New("refusing non-HTTPS redirect from CT log")
	}
	if len(via) > 0 && !strings.EqualFold(req.URL.Host, via[0].URL.Host) {
		return fmt.Errorf("refusing cross-host redirect from CT log to %s", req.URL.Host)
	}
	return nil
}

func (r *Runner) queryCTLog(ctx context.Context, zone string) ([]ctLogEntry, error) {
	return r.queryCTLogQuery(ctx, "%."+zone)
}

func (r *Runner) queryCTLogQuery(ctx context.Context, query string) ([]ctLogEntry, error) {
	base := strings.TrimSpace(r.ctBaseURL)
	if base == "" {
		base = defaultCTBaseURL
	}
	u, err := url.Parse(base)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid CT log URL %q (must use https://)", base)
	}
	q := u.Query()
	q.Set("q", query)
	q.Set("output", "json")
	u.RawQuery = q.Encode()

	hc := r.ctClient
	if hc == nil {
		var tr *http.Transport
		if dt, ok := http.DefaultTransport.(*http.Transport); ok {
			tr = dt.Clone()
		} else {
			tr = &http.Transport{Proxy: http.ProxyFromEnvironment}
		}
		tr.DisableKeepAlives = true
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		hc = &http.Client{
			Timeout:       ctQueryTimeout,
			Transport:     tr,
			CheckRedirect: ctCheckRedirect,
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "hogman/"+r.clientVersion())

	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCTResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxCTResponseBytes {
		return nil, fmt.Errorf("CT log response exceeded %d bytes (refusing truncated audit)", maxCTResponseBytes)
	}
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			return nil, fmt.Errorf("HTTP %d (the public CT log may be busy or rate-limiting; try again in a minute)", resp.StatusCode)
		}
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" || trimmed == "null" {
		return nil, nil
	}
	var entries []ctLogEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, fmt.Errorf("unexpected CT log response format: %w", err)
	}
	return entries, nil
}

type ctAggKey struct {
	name           string
	issuer         string
	expired        bool
	serialMismatch bool
	priorRenewal   bool
	serial         string // populated when serialMismatch or priorRenewal so distinct certs stay separate
}

type ctAggState struct {
	finding  Finding
	notAfter time.Time
	hasAfter bool
}

func evaluateCTAudit(zone, source string, now time.Time, knownNames []string, localInfo map[string]*localShareCertInfo, localWarnings []string, entries []ctLogEntry, includeExpired bool) Report {
	knownSet := make(map[string]bool, len(knownNames))
	for _, n := range knownNames {
		knownSet[normalizeDNSName(n)] = true
	}

	suffix := "." + zone
	parentZone, hasParent := state.PensParentZone(zone)
	agg := make(map[ctAggKey]*ctAggState)

	// For each local share, compute the earliest not_before covered by
	// known serials (current leaf cert and any CT entry whose serial matches
	// issued-serials history). Only unmatched certs strictly older than that
	// earliest recorded cert stay soft ("likely a previous renewal"); any
	// unmatched cert issued between two recorded renewals fails hard.
	earliestKnownNotBefore := make(map[string]time.Time, len(localInfo))
	for fqdn, li := range localInfo {
		if li != nil && !li.currentNotBefore.IsZero() {
			earliestKnownNotBefore[fqdn] = li.currentNotBefore
		}
	}
	for _, e := range entries {
		normSerial := normalizeHexSerial(e.SerialNumber)
		if normSerial == "" {
			continue
		}
		nb, hasNB := parseCTTime(e.NotBefore)
		if !hasNB {
			continue
		}
		for _, rawName := range extractCTEntryNames(e) {
			dnsName := normalizeDNSName(rawName)
			li := localInfo[dnsName]
			if li == nil || !li.knownSerials[normSerial] {
				continue
			}
			if cur, ok := earliestKnownNotBefore[dnsName]; !ok || nb.Before(cur) {
				earliestKnownNotBefore[dnsName] = nb
			}
		}
	}

	for _, e := range entries {
		names := extractCTEntryNames(e)
		if len(names) == 0 {
			continue
		}
		nb, hasNB := parseCTTime(e.NotBefore)
		na, hasNA := parseCTTime(e.NotAfter)
		// Fail closed: an unparseable not_after is treated as active.
		expired := hasNA && !na.After(now)

		sanIssuer := penapi.SanitizeAPIErrorMsg(e.IssuerName)
		issuerOrg := penapi.SanitizeAPIErrorMsg(parseIssuerOrg(e.IssuerName))
		expectedIss := isExpectedCTIssuer(issuerOrg)
		normSerial := normalizeHexSerial(e.SerialNumber)

		seenInEntry := make(map[string]bool, len(names))
		for _, rawName := range names {
			dnsName := normalizeDNSName(rawName)
			if dnsName == "" || seenInEntry[dnsName] {
				continue
			}
			inZone := dnsName == zone || strings.HasSuffix(dnsName, suffix)
			inAdmin := hasParent && isAdminDashboardFQDN(dnsName, parentZone) && (knownSet[dnsName] || localInfo[dnsName] != nil)
			if !inZone && !inAdmin {
				continue
			}
			seenInEntry[dnsName] = true

			sanName := penapi.SanitizeAPIErrorMsg(dnsName)
			isKnown := knownSet[dnsName]
			li := localInfo[dnsName]
			isLocalShare := li != nil && len(li.knownSerials) > 0
			var localMatchPtr *bool
			serialMismatch := false
			priorRenewal := false
			if isLocalShare {
				if normSerial == "" {
					// Fail closed: an active CT entry for a local share that
					// lacks a parseable serial cannot be verified against local
					// CertMagic serials.
					if !expired {
						matched := false
						localMatchPtr = &matched
						serialMismatch = true
					}
				} else {
					matched := li.knownSerials[normSerial]
					localMatchPtr = &matched
					if !expired && !matched {
						// Only unmatched active certs issued strictly before the
						// earliest known cert for this share (earliest CT entry
						// matching issued-serials history, or the current leaf cert
						// when no earlier history exists) are treated as soft likely
						// prior renewals. Unparseable not_before or
						// not_before >= cutoff fails hard, catching rogue certs
						// issued between two recorded renewals.
						cutoff := earliestKnownNotBefore[dnsName]
						if hasNB && !cutoff.IsZero() && nb.Before(cutoff) {
							priorRenewal = true
						} else {
							serialMismatch = true
						}
					}
				}
			}

			unexpected := !isKnown || !expectedIss || serialMismatch
			var reasons []string
			if !isKnown {
				reasons = append(reasons, "not_in_directory")
			}
			if !expectedIss {
				reasons = append(reasons, "unexpected_issuer")
			}
			if serialMismatch {
				reasons = append(reasons, "serial_mismatch")
			}
			if priorRenewal {
				reasons = append(reasons, "unverified_prior_renewal")
			}

			k := ctAggKey{
				name:           sanName,
				issuer:         sanIssuer,
				expired:        expired,
				serialMismatch: serialMismatch,
				priorRenewal:   priorRenewal,
			}
			if serialMismatch || priorRenewal {
				k.serial = normSerial
			}
			cur, ok := agg[k]
			if !ok {
				f := Finding{
					Name:             sanName,
					Issuer:           sanIssuer,
					IssuerOrg:        issuerOrg,
					SerialNumber:     normSerial,
					Known:            isKnown,
					ExpectedIssuer:   expectedIss,
					LocalShare:       isLocalShare,
					LocalSerialMatch: localMatchPtr,
					PriorRenewal:     priorRenewal,
					Unexpected:       unexpected,
					Reasons:          reasons,
					LatestID:         e.ID,
					CTEntries:        1,
				}
				if hasNB {
					f.NotBefore = nb.UTC().Format(time.RFC3339)
				}
				if hasNA {
					f.NotAfter = na.UTC().Format(time.RFC3339)
				}
				agg[k] = &ctAggState{finding: f, notAfter: na, hasAfter: hasNA}
				continue
			}

			cur.finding.CTEntries++
			newer := false
			switch {
			case !cur.hasAfter && hasNA:
				newer = false // preserve fail-closed unknown expiry
			case cur.hasAfter && hasNA && na.After(cur.notAfter):
				newer = true
			case cur.hasAfter == hasNA && na.Equal(cur.notAfter) && e.ID > cur.finding.LatestID:
				newer = true
			}
			if newer {
				cur.notAfter = na
				cur.hasAfter = hasNA
				cur.finding.LatestID = e.ID
				if normSerial != "" {
					cur.finding.SerialNumber = normSerial
				}
				if hasNB {
					cur.finding.NotBefore = nb.UTC().Format(time.RFC3339)
				}
				if hasNA {
					cur.finding.NotAfter = na.UTC().Format(time.RFC3339)
				}
			}
		}
	}

	active := make([]Finding, 0)
	expired := make([]Finding, 0)
	unexpectedCount := 0
	for k, st := range agg {
		if k.expired {
			expired = append(expired, st.finding)
		} else {
			if st.finding.Unexpected {
				unexpectedCount++
			}
			active = append(active, st.finding)
		}
	}

	sortFindings := func(fs []Finding) {
		sort.Slice(fs, func(i, j int) bool {
			if fs[i].Unexpected != fs[j].Unexpected {
				return fs[i].Unexpected
			}
			if fs[i].PriorRenewal != fs[j].PriorRenewal {
				return fs[i].PriorRenewal
			}
			if fs[i].Name != fs[j].Name {
				return fs[i].Name < fs[j].Name
			}
			if fs[i].Issuer != fs[j].Issuer {
				return fs[i].Issuer < fs[j].Issuer
			}
			return fs[i].SerialNumber < fs[j].SerialNumber
		})
	}
	sortFindings(active)
	sortFindings(expired)

	rep := Report{
		OK:                unexpectedCount == 0,
		Zone:              zone,
		Source:            source,
		CheckedAt:         now.UTC().Format(time.RFC3339),
		KnownNames:        knownNames,
		LocalCertWarnings: localWarnings,
		ActiveChecked:     len(active),
		ExpiredCount:      len(expired),
		UnexpectedCount:   unexpectedCount,
		Findings:          active,
	}
	if includeExpired {
		rep.Expired = expired
	}
	return rep
}

func extractCTEntryNames(e ctLogEntry) []string {
	var out []string
	if strings.TrimSpace(e.NameValue) != "" {
		for _, line := range strings.FieldsFunc(e.NameValue, func(r rune) bool { return r == '\n' || r == '\r' }) {
			if s := strings.TrimSpace(line); s != "" {
				out = append(out, s)
			}
		}
	}
	if cn := strings.TrimSpace(e.CommonName); cn != "" {
		out = append(out, cn)
	}
	return out
}

func parseCTTime(raw string) (time.Time, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return time.Time{}, false
	}
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		"2006-01-02 15:04:05",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

// parseIssuerOrg extracts the sole Organization (O=) RDN attribute from a CT
// log's comma-separated issuer distinguished name (e.g. "C=US, O=Let's Encrypt, CN=E6").
// Multiple O= attributes or non-O= fields (such as CN=) are rejected so a rogue
// CA cannot spoof an expected organization name.
func parseIssuerOrg(issuerDN string) string {
	parts := splitRDNs(issuerDN)
	org := ""
	seen := 0
	for _, p := range parts {
		k, v, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), "O") {
			seen++
			if seen > 1 {
				return ""
			}
			val := strings.TrimSpace(v)
			if len(val) >= 2 && val[0] == '"' && val[len(val)-1] == '"' {
				val = val[1 : len(val)-1]
			}
			org = strings.ReplaceAll(val, `\,`, ",")
		}
	}
	return org
}

func splitRDNs(dn string) []string {
	var parts []string
	var cur strings.Builder
	inQuotes := false
	escaped := false
	for i := 0; i < len(dn); i++ {
		ch := dn[i]
		if escaped {
			cur.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' {
			cur.WriteByte(ch)
			escaped = true
			continue
		}
		if ch == '"' {
			inQuotes = !inQuotes
			cur.WriteByte(ch)
			continue
		}
		if ch == ',' && !inQuotes {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	return parts
}

func isExpectedCTIssuer(org string) bool {
	switch strings.TrimSpace(org) {
	case "Let's Encrypt", "Google Trust Services", "Google Trust Services LLC":
		return true
	default:
		return false
	}
}
