package penapi

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/internal/clierr"
	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/loopbackdns"
	"github.com/galderwood/hogman/core/join/internal/state"
)

type HomeCertStatus struct {
	State         string `json:"state"`
	RetryAfterSec int    `json:"retry_after_sec,omitempty"`
}

type NetworkInfo struct {
	Zone        string          `json:"zone"`
	LoginServer string          `json:"login_server"`
	CertMode    string          `json:"cert_mode"`
	Portal      string          `json:"portal"`
	DNSServer   string          `json:"dns_server"`
	HomeCert    *HomeCertStatus `json:"home_cert,omitempty"`
}

type Enrolment struct {
	Handle  string `json:"handle"`
	Kind    string `json:"kind,omitempty"`
	AuthKey string `json:"auth_key"`
}

type RedeemError struct {
	Status int
	Code   string
	Msg    string
}

func (e *RedeemError) Error() string { return e.Msg }

// IsInvalidToken reports whether err is a uniform HTTP 403 invalid-token
// rejection from /hogman/v1/redeem (including legacy servers that returned
// "invite not valid" without a machine-readable code).
func IsInvalidToken(err error) bool {
	var re *RedeemError
	if !errors.As(err, &re) || re.Status != http.StatusForbidden {
		return false
	}
	return re.Code == "invalid_token" || (re.Code == "" && re.Msg == "invite not valid")
}

// FriendlyInvalidTokenMessage returns actionable rejection copy tailored
// strictly to the syntax the user supplied (never server state, preserving G1
// uniform-error behavior across every failure reason).
func FriendlyInvalidTokenMessage(codeHint string, isPenCode, forShare bool) string {
	if forShare || codeHint == "s" {
		return "This share setup code isn't valid. It may have expired, already been used, or been cancelled. Open your dashboard → Connected computers → + Connect a computer to generate a fresh one."
	}
	switch codeHint {
	case "i":
		return "This invite isn't valid. It may have expired, already been used, or been cancelled. Ask whoever sent it for a fresh link."
	case "c":
		return "This pen code isn't valid. It may have expired, reached its join limit, or been closed. Ask an admin for the current pen code."
	case "d":
		return "This device setup code isn't valid. It may have expired, already been used, or been cancelled. Open your dashboard under Devices to create a fresh one."
	default:
		if isPenCode {
			// Bare <pen>/<code> has CodeHint=="" and IsPenCode==true.
			return "This code isn't valid. It may have expired, already been used, or been closed. Check for typos, or ask an admin for a fresh link or pen code."
		}
		// Legacy #t= invite link has CodeHint=="" and IsPenCode==false.
		return "This invite isn't valid. It may have expired, already been used, or been cancelled. Ask whoever sent it for a fresh link."
	}
}

func ControlClient(caFile string) (*http.Client, error) {
	return controlHTTPClient(caFile, "", 20*time.Second)
}

func ControlClientWithPEM(caPEM string) (*http.Client, error) {
	return controlHTTPClient("", caPEM, 20*time.Second)
}

func controlHTTPClient(caFile, caPEM string, timeout time.Duration) (*http.Client, error) {
	if timeout <= 0 {
		timeout = 20 * time.Second
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" || caPEM != "" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if caFile != "" {
			b, err := os.ReadFile(caFile)
			if err != nil || !pool.AppendCertsFromPEM(b) {
				return nil, clierr.Errorf("--control-ca: cannot read a certificate from %s", caFile)
			}
		}
		if caPEM != "" {
			if !pool.AppendCertsFromPEM([]byte(caPEM)) {
				return nil, clierr.Errorf("saved control CA certificate is unreadable")
			}
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool}
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("stopped after 5 redirects")
			}
			orig := via[0].URL
			if !strings.EqualFold(req.URL.Host, orig.Host) {
				return fmt.Errorf("refusing cross-host redirect to %s", req.URL.Host)
			}
			if strings.EqualFold(orig.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("refusing HTTPS downgrade redirect")
			}
			return nil
		},
	}, nil
}

// PenStatusKind classifies a pen's public /hogman/v1/network status response.
type PenStatusKind int

const (
	PenStatusActive PenStatusKind = iota
	PenStatusDeleted
	PenStatusSleeping
	PenStatusUnreachable
)

// PenStatus describes the gate-reported lifecycle state of a pen over pinned TLS.
type PenStatus struct {
	Kind       PenStatusKind
	Since      int64 // optional Unix seconds (0 when omitted)
	StatusCode int   // HTTP status code received (0 on transport/DNS/TLS error)
	Err        error // non-nil unless Kind == PenStatusActive
}

// SinceDate returns Since formatted as UTC YYYY-MM-DD, or "" when absent.
func (s PenStatus) SinceDate() string {
	if s.Since <= 0 {
		return ""
	}
	return time.Unix(s.Since, 0).UTC().Format("2006-01-02")
}

// ProbePenStatus checks GET https://<loginHost>/hogman/v1/network over pinned
// TLS (failing closed: 410 is treated as permanently deleted ONLY when the
// response carries valid JSON {"state":"deleted"}).
func ProbePenStatus(loginServer, caFile, caPEM string, timeout time.Duration) PenStatus {
	raw := strings.TrimSpace(loginServer)
	if raw == "" {
		return PenStatus{Kind: PenStatusUnreachable, Err: errors.New("missing server address")}
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return PenStatus{Kind: PenStatusUnreachable, Err: fmt.Errorf("invalid server address %q", loginServer)}
	}
	if timeout <= 0 {
		timeout = 4 * time.Second
	}
	c, err := controlHTTPClient(caFile, caPEM, timeout)
	if err != nil {
		return PenStatus{Kind: PenStatusUnreachable, Err: err}
	}
	resp, err := c.Get("https://" + strings.ToLower(u.Host) + "/hogman/v1/network")
	if err != nil {
		return PenStatus{Kind: PenStatusUnreachable, Err: err}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))

	var payload struct {
		State string `json:"state"`
		Since int64  `json:"since"`
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return PenStatus{Kind: PenStatusActive, StatusCode: http.StatusOK}
	case http.StatusGone:
		if err := json.Unmarshal(body, &payload); err == nil && payload.State == "deleted" {
			since := payload.Since
			if since < 0 {
				since = 0
			}
			return PenStatus{
				Kind:       PenStatusDeleted,
				Since:      since,
				StatusCode: http.StatusGone,
				Err:        errors.New("pen was deleted"),
			}
		}
		// Fail closed: a bare/non-JSON 410 (for example from a proxy) must never
		// trigger owner-check bypass or deletion prompts.
		return PenStatus{
			Kind:       PenStatusUnreachable,
			StatusCode: http.StatusGone,
			Err:        fmt.Errorf("pen server returned HTTP %d", resp.StatusCode),
		}
	case http.StatusServiceUnavailable:
		if err := json.Unmarshal(body, &payload); err == nil && payload.State == "sleeping" {
			since := payload.Since
			if since < 0 {
				since = 0
			}
			return PenStatus{
				Kind:       PenStatusSleeping,
				Since:      since,
				StatusCode: http.StatusServiceUnavailable,
				Err:        errors.New("pen is asleep"),
			}
		}
		// Fallback for older D-35 hosts returning HTML 503 on /hogman/v1/network.
		if strings.Contains(string(body), "This pen is asleep") {
			return PenStatus{
				Kind:       PenStatusSleeping,
				StatusCode: http.StatusServiceUnavailable,
				Err:        errors.New("pen is asleep"),
			}
		}
		return PenStatus{
			Kind:       PenStatusUnreachable,
			StatusCode: http.StatusServiceUnavailable,
			Err:        fmt.Errorf("pen server returned HTTP %d", resp.StatusCode),
		}
	default:
		return PenStatus{
			Kind:       PenStatusUnreachable,
			StatusCode: resp.StatusCode,
			Err:        fmt.Errorf("pen server returned HTTP %d", resp.StatusCode),
		}
	}
}

func TestACMECAPool() (*x509.CertPool, error) {
	path := strings.TrimSpace(os.Getenv("HOGMAN_ACME_CA_ROOT"))
	if path == "" {
		return nil, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, clierr.Errorf("HOGMAN_ACME_CA_ROOT: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(b) {
		return nil, clierr.Errorf("HOGMAN_ACME_CA_ROOT: %s contains no valid certificate", path)
	}
	return pool, nil
}

func ValidateNetworkInfo(host string, n *NetworkInfo) error {
	if n.CertMode != "" && n.CertMode != "public" {
		return clierr.Errorf("%s returned unsupported certificate mode %q", host, n.CertMode)
	}
	if err := link.ValidatePublicZone(host, n.Zone); err != nil {
		return err
	}
	if n.LoginServer != "https://"+host {
		return clierr.Errorf("refusing: %s redirected login to %q instead of https://%s", host, n.LoginServer, host)
	}
	if n.Portal != "https://home."+n.Zone {
		return clierr.Errorf("refusing: %s returned unexpected portal address %q", host, n.Portal)
	}
	if n.DNSServer != "" {
		addr, err := netip.ParseAddr(n.DNSServer)
		if err != nil || !link.InMeshRanges(addr) {
			return clierr.Errorf("refusing: %s returned non-mesh DNS address %q", host, n.DNSServer)
		}
	}
	return nil
}

func FetchNetwork(c *http.Client, host string) (*NetworkInfo, error) {
	resp, err := c.Get("https://" + host + "/hogman/v1/network")
	if err != nil {
		return nil, clierr.Errorf("cannot reach the network at %s: %v", host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, clierr.Errorf("%s did not answer as a Hogman network (HTTP %d)", host, resp.StatusCode)
	}
	var n NetworkInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&n); err != nil {
		return nil, clierr.Errorf("%s sent an unreadable answer: %v", host, err)
	}
	if err := ValidateNetworkInfo(host, &n); err != nil {
		return nil, err
	}
	return &n, nil
}

func Redeem(c *http.Client, host, token, handle string) (*Enrolment, error) {
	return RedeemWithPurpose(c, host, token, handle, "")
}

func RedeemWithPurpose(c *http.Client, host, token, handle, purpose string) (*Enrolment, error) {
	payload := map[string]string{"token": token, "handle": handle}
	if purpose != "" {
		payload["purpose"] = purpose
	}
	body, _ := json.Marshal(payload)
	resp, err := c.Post("https://"+host+"/hogman/v1/redeem", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, clierr.Errorf("cannot reach the network: %v", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != 201 {
		var e struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}
		_ = json.Unmarshal(data, &e)
		msg := SanitizeAPIErrorMsg(e.Error)
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return nil, &RedeemError{Status: resp.StatusCode, Code: strings.TrimSpace(e.Code), Msg: msg}
	}
	var en Enrolment
	if err := json.Unmarshal(data, &en); err != nil || en.AuthKey == "" {
		return nil, clierr.Errorf("the network accepted the invite but sent an unreadable answer")
	}
	return &en, nil
}

// PenClient talks to the pen's home page as this computer, through its own
// running local agent proxy.
func PenClient(cfg *state.AgentConfig) (*http.Client, error) {
	pool, err := TestACMECAPool()
	if err != nil {
		return nil, fmt.Errorf("reading HOGMAN_ACME_CA_ROOT: %w", err)
	}
	pu, err := url.Parse(cfg.ProxyURL())
	if err != nil {
		return nil, err
	}
	return &http.Client{
		Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: &http.Transport{
			DisableKeepAlives: true,
			Proxy:             http.ProxyURL(pu),
			DialContext:       loopbackdns.NewDialContext(&net.Dialer{Timeout: 8 * time.Second, KeepAlive: 30 * time.Second}),
			TLSClientConfig:   &tls.Config{RootCAs: pool},
		},
	}, nil
}
