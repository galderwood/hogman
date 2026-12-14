package penacme

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/libdns/libdns"
	"github.com/mholt/acmez/v3"
	"github.com/mholt/acmez/v3/acme"

	"github.com/galderwood/hogman/core/internal/acmeutil"
	"github.com/galderwood/hogman/core/join/internal/penapi"
)

const defaultFallbackACMECA = "https://dv.acme-v02.api.pki.goog/directory"

// AdminProofSigner signs key-bound admin ACME DNS-01 proofs for action
// ("set" or "delete") over challengeFQDN and value.
type AdminProofSigner func(action, challengeFQDN, value string) (*acmeutil.AdminProof, error)

// MeshTXTProvider writes and cleans up DNS-01 TXT records through the pen
// registrar's /api/acme/txt mesh endpoint using the caller's mesh identity.
type MeshTXTProvider struct {
	hc               *http.Client
	penZone          string
	adminHost        string
	adminProofSigner AdminProofSigner
}

// NewMeshTXTProvider constructs a DNS-01 TXT provider targeting penZone over hc.
func NewMeshTXTProvider(hc *http.Client, penZone string) *MeshTXTProvider {
	return &MeshTXTProvider{
		hc:      hc,
		penZone: strings.TrimSuffix(strings.ToLower(strings.TrimSpace(penZone)), "."),
	}
}

// NewAdminMeshTXTProvider constructs a DNS-01 TXT provider for a laptop's
// key-bound admin-<id>.<pensParentZone> host, signing each set/delete call with
// signer and sending {"name": adminHost, "value": txt, "admin_proof": ...}.
func NewAdminMeshTXTProvider(hc *http.Client, penZone, adminHost string, signer AdminProofSigner) *MeshTXTProvider {
	return &MeshTXTProvider{
		hc:               hc,
		penZone:          strings.TrimSuffix(strings.ToLower(strings.TrimSpace(penZone)), "."),
		adminHost:        strings.TrimSuffix(strings.ToLower(strings.TrimSpace(adminHost)), "."),
		adminProofSigner: signer,
	}
}

func (p *MeshTXTProvider) recordNameForACME(zone, rrName string) (name, challengeFQDN string, err error) {
	fqdn := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(libdns.AbsoluteName(rrName, zone))), ".")
	rest, ok := strings.CutPrefix(fqdn, "_acme-challenge.")
	if !ok {
		return "", "", fmt.Errorf("unexpected ACME challenge record %q", fqdn)
	}
	if p.adminProofSigner != nil {
		if p.adminHost == "" || rest != p.adminHost {
			return "", "", fmt.Errorf("challenge record %q does not match expected admin host %q", fqdn, p.adminHost)
		}
		return p.adminHost, fqdn, nil
	}
	ownerName, ok := strings.CutSuffix(rest, "."+p.penZone)
	if !ok || ownerName == "" {
		return "", "", fmt.Errorf("challenge record %q is outside pen zone %s", fqdn, p.penZone)
	}
	return ownerName, fqdn, nil
}

type meshACMETXTRequest struct {
	Name       string               `json:"name"`
	Value      string               `json:"value"`
	AdminProof *acmeutil.AdminProof `json:"admin_proof,omitempty"`
}

func (p *MeshTXTProvider) AppendRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	type createdRecord struct {
		name          string
		challengeFQDN string
		value         string
	}
	var created []createdRecord
	out := make([]libdns.Record, 0, len(recs))
	for _, r := range recs {
		rr := r.RR()
		if !strings.EqualFold(rr.Type, "TXT") {
			return nil, fmt.Errorf("mesh ACME TXT provider supports TXT only, got %q", rr.Type)
		}
		name, challengeFQDN, err := p.recordNameForACME(zone, rr.Name)
		if err != nil {
			return nil, err
		}
		reqBody := meshACMETXTRequest{Name: name, Value: rr.Data}
		if p.adminProofSigner != nil {
			proof, perr := p.adminProofSigner("set", challengeFQDN, rr.Data)
			if perr != nil {
				return nil, fmt.Errorf("sign admin ACME set proof: %w", perr)
			}
			reqBody.AdminProof = proof
		}
		if _, err := penapi.HomeAPICtx(ctx, p.hc, p.penZone, http.MethodPost, "/acme/txt", reqBody, nil); err != nil {
			for _, prev := range created {
				delBody := meshACMETXTRequest{Name: prev.name, Value: prev.value}
				if p.adminProofSigner != nil {
					if delProof, derr := p.adminProofSigner("delete", prev.challengeFQDN, prev.value); derr == nil {
						delBody.AdminProof = delProof
					} else {
						continue
					}
				}
				_, _ = penapi.HomeAPICtx(context.Background(), p.hc, p.penZone, http.MethodDelete, "/acme/txt", delBody, nil)
			}
			return nil, err
		}
		created = append(created, createdRecord{name: name, challengeFQDN: challengeFQDN, value: rr.Data})
		out = append(out, libdns.TXT{Name: rr.Name, TTL: rr.TTL, Text: rr.Data})
	}
	return out, nil
}

func (p *MeshTXTProvider) DeleteRecords(ctx context.Context, zone string, recs []libdns.Record) ([]libdns.Record, error) {
	out := make([]libdns.Record, 0, len(recs))
	for _, r := range recs {
		rr := r.RR()
		if !strings.EqualFold(rr.Type, "TXT") {
			continue
		}
		name, challengeFQDN, err := p.recordNameForACME(zone, rr.Name)
		if err != nil {
			return out, err
		}
		reqBody := meshACMETXTRequest{Name: name, Value: rr.Data}
		if p.adminProofSigner != nil {
			proof, perr := p.adminProofSigner("delete", challengeFQDN, rr.Data)
			if perr != nil {
				return out, fmt.Errorf("sign admin ACME delete proof: %w", perr)
			}
			reqBody.AdminProof = proof
		}
		_, err = penapi.HomeAPICtx(ctx, p.hc, p.penZone, http.MethodDelete, "/acme/txt", reqBody, nil)
		if err != nil {
			var me *penapi.HomeAPIError
			if !errors.As(err, &me) || me.Status != http.StatusNotFound {
				return out, err
			}
		}
		out = append(out, libdns.TXT{Name: rr.Name, TTL: rr.TTL, Text: rr.Data})
	}
	return out, nil
}

// DNSStepError marks errors originating from DNS record setup or local DNS
// propagation checks so failover never switches CAs when DNS is at fault.
type DNSStepError struct{ Err error }

func (e DNSStepError) Error() string { return e.Err.Error() }
func (e DNSStepError) Unwrap() error { return e.Err }

type dns01GateSolver struct {
	inner acmez.Solver
}

func (s dns01GateSolver) Present(ctx context.Context, ch acme.Challenge) error {
	if err := s.inner.Present(ctx, ch); err != nil {
		return DNSStepError{Err: err}
	}
	return nil
}

func (s dns01GateSolver) Wait(ctx context.Context, ch acme.Challenge) error {
	if waiter, ok := s.inner.(acmez.Waiter); ok {
		if err := waiter.Wait(ctx, ch); err != nil {
			return DNSStepError{Err: err}
		}
	}
	return nil
}

func (s dns01GateSolver) CleanUp(ctx context.Context, ch acme.Challenge) error {
	return s.inner.CleanUp(ctx, ch)
}

func isDuplicateCertRateLimitErr(err error) bool {
	return acmeutil.IsDuplicateCertRateLimitErr(err)
}

func isTooManyFailedAuthErr(err error) bool {
	return acmeutil.IsTooManyFailedAuthErr(err)
}

func duplicateCertRetryDelay(err error, now time.Time) time.Duration {
	return acmeutil.DuplicateCertRetryDelay(err, now)
}

func failedAuthRetryDelay(err error, now time.Time) time.Duration {
	return acmeutil.FailedAuthRetryDelay(err, now)
}

// ShouldFailoverACME returns true only for CA rate limits, CA 5xx responses,
// or CA transport/outage failures, never for DNS-side failures (including the
// registrar's 429 rate limits), caller cancellations, duplicate-certificate
// ("exact set of identifiers") 429 limits, or failed-authorization 429 limits.
func ShouldFailoverACME(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	var dnsErr DNSStepError
	if errors.As(err, &dnsErr) {
		return false
	}
	return acmeutil.ShouldFailoverError(err)
}

// ACMEConfig configures a single-hostname DNS-01 ACME certificate manager.
type ACMEConfig struct {
	Zone               string
	Host               string
	StorageDir         string
	RetryStateDir      string
	PrimaryCA          string
	FallbackCA         string
	Email              string
	CARootFile         string
	Resolvers          []string
	PropagationDelay   time.Duration
	PropagationTimeout time.Duration
	HTTPClient         *http.Client
	Logger             *slog.Logger
	AdminProofSigner   AdminProofSigner
}

// Config is an alias for ACMEConfig.
type Config = ACMEConfig

func parseCSVEnv(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(part); err != nil {
			part = net.JoinHostPort(part, "53")
		}
		out = append(out, part)
	}
	return out
}

// ACMEConfigFromEnv builds an ACMEConfig populated with standard HOGMAN_ACME_*
// environment overrides.
func ACMEConfigFromEnv(zone, host, storageDir string, hc *http.Client) ACMEConfig {
	primaryCA := strings.TrimSpace(os.Getenv("HOGMAN_ACME_CA_URL"))
	fallbackCA := ""
	if raw, ok := os.LookupEnv("HOGMAN_ACME_FALLBACK_CA_URL"); ok {
		raw = strings.TrimSpace(raw)
		if !strings.EqualFold(raw, "off") && !strings.EqualFold(raw, "none") {
			fallbackCA = raw
		}
	} else if primaryCA == "" {
		// Default fallback CA only applies when using the default production CA,
		// so test overrides do not dial external fallback CAs unexpectedly.
		fallbackCA = defaultFallbackACMECA
	}
	if primaryCA == "" {
		primaryCA = certmagic.LetsEncryptProductionCA
	}

	var propDelay, propTimeout time.Duration
	if s := strings.TrimSpace(os.Getenv("HOGMAN_ACME_PROPAGATION_DELAY")); s != "" {
		if d, err := time.ParseDuration(s); err == nil && d >= 0 {
			propDelay = d
		}
	}
	if s := strings.TrimSpace(os.Getenv("HOGMAN_ACME_PROPAGATION_TIMEOUT")); s != "" {
		if d, err := time.ParseDuration(s); err == nil && d > 0 {
			propTimeout = d
		}
	}

	return ACMEConfig{
		Zone:               zone,
		Host:               host,
		StorageDir:         storageDir,
		PrimaryCA:          primaryCA,
		FallbackCA:         fallbackCA,
		Email:              strings.TrimSpace(os.Getenv("HOGMAN_ACME_EMAIL")),
		CARootFile:         strings.TrimSpace(os.Getenv("HOGMAN_ACME_CA_ROOT")),
		Resolvers:          parseCSVEnv(os.Getenv("HOGMAN_ACME_RESOLVERS")),
		PropagationDelay:   propDelay,
		PropagationTimeout: propTimeout,
		HTTPClient:         hc,
	}
}

// DefaultConfig returns the standard env-configured ACMEConfig for a hostname
// in zone using storageDir and mesh HTTP client hc.
func DefaultConfig(zone, host, storageDir string, hc *http.Client) ACMEConfig {
	return ACMEConfigFromEnv(zone, host, storageDir, hc)
}
