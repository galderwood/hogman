package acme

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/internal/acmeutil"
)

// TXTValueRE matches a valid ACME DNS-01 challenge TXT token.
var TXTValueRE = regexp.MustCompile(`^[A-Za-z0-9_-]{16,128}$`)

// ChallengeError is returned when the host's challenge DNS service is
// unreachable or responds with a non-2xx HTTP status.
type ChallengeError struct {
	Status     int
	Msg        string
	RetryAfter int
}

func (e *ChallengeError) Error() string { return e.Msg }

// EABPair holds one single-use External Account Binding credential returned by
// the challenge DNS service for registering a fallback ACME account.
type EABPair struct {
	KID        string `json:"kid"`
	HMACB64URL string `json:"hmac_b64url"`
	// Contact is the operator's address for the fallback account (Google
	// requires one). Set by the host, never a member's address.
	Contact string `json:"contact,omitempty"`
}

type Backend interface {
	SetTXT(ctx context.Context, fqdn, value string) error
	DeleteTXT(ctx context.Context, fqdn, value string) error
	MintEAB(ctx context.Context) (*EABPair, error)
}

// PrecheckBackend is an optional extension of Backend that checks whether
// challenge-dns will accept a DNS-01 TXT record for fqdn BEFORE creating an
// ACME order, preventing local rate-limit or free-pool refusals from burning
// Let's Encrypt failed-authorization limits.
type PrecheckBackend interface {
	CheckTXT(ctx context.Context, fqdn string) error
}

// AdminTXTBackend is an optional extension of Backend that forwards key-bound
// AdminProof objects for per-laptop admin-<id>.<pensParentZone> DNS-01 records.
type AdminTXTBackend interface {
	SetAdminTXT(ctx context.Context, fqdn, value string, proof *acmeutil.AdminProof) error
	DeleteAdminTXT(ctx context.Context, fqdn, value string, proof *acmeutil.AdminProof) error
}

// HomeCertStatus summarizes non-sensitive home.<zone> TLS certificate readiness
// for /hogman/v1/network so clients and the /join page can explain capacity or
// issuance waits instead of leaving users with a raw TLS handshake failure.
type HomeCertStatus struct {
	State         string `json:"state"`                     // "issuing" | "capacity_wait" | "rate_limited"
	RetryAfterSec int    `json:"retry_after_sec,omitempty"` // remaining seconds until next attempt
}

// ChallengeDNSClient implements Backend over the challenge DNS HTTP API
// (either Unix domain socket via unix:///path or unix:/path, or http(s)://...).
type ChallengeDNSClient struct {
	baseURL string
	token   string
	http    *http.Client
}

var _ Backend = (*ChallengeDNSClient)(nil)
var _ PrecheckBackend = (*ChallengeDNSClient)(nil)
var _ AdminTXTBackend = (*ChallengeDNSClient)(nil)

// NewChallengeDNSClient builds a client from CHALLENGE_DNS_URL and token.
func NewChallengeDNSClient(baseURL, token string) (*ChallengeDNSClient, error) {
	baseURL = strings.TrimSpace(baseURL)
	if baseURL == "" {
		return nil, errors.New("challenge DNS URL is empty")
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("challenge DNS token is empty")
	}

	var normalizedBase string
	var client *http.Client

	switch {
	case strings.HasPrefix(baseURL, "unix://"), strings.HasPrefix(baseURL, "unix:"):
		sockPath := strings.TrimPrefix(strings.TrimPrefix(baseURL, "unix://"), "unix:")
		if sockPath == "" {
			return nil, fmt.Errorf("invalid unix socket URL %q", baseURL)
		}
		normalizedBase = "http://unix"
		client = newUnixHTTPClient(sockPath, 15*time.Second)
	default:
		u, err := url.Parse(baseURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return nil, fmt.Errorf("invalid challenge DNS URL %q", baseURL)
		}
		normalizedBase = strings.TrimRight(u.String(), "/")
		client = &http.Client{Timeout: 15 * time.Second}
	}

	return &ChallengeDNSClient{
		baseURL: normalizedBase,
		token:   token,
		http:    client,
	}, nil
}

func newUnixHTTPClient(sockPath string, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: timeout}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", sockPath)
			},
		},
	}
}

func normalizeFQDN(fqdn string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
}

func (c *ChallengeDNSClient) doJSON(ctx context.Context, method, path string, in, out any, okCodes ...int) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return &ChallengeError{Status: http.StatusServiceUnavailable, Msg: fmt.Sprintf("challenge DNS unavailable: %v", err)}
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return &ChallengeError{Status: http.StatusServiceUnavailable, Msg: fmt.Sprintf("reading challenge DNS response: %v", err)}
	}

	for _, code := range okCodes {
		if resp.StatusCode == code {
			if out != nil && len(bytes.TrimSpace(respBytes)) > 0 {
				if err := json.Unmarshal(respBytes, out); err != nil {
					return fmt.Errorf("challenge DNS invalid JSON: %w", err)
				}
			}
			return nil
		}
	}

	msg := strings.TrimSpace(string(respBytes))
	var apiErr struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(respBytes, &apiErr) == nil && apiErr.Error != "" {
		msg = apiErr.Error
	}
	if msg == "" {
		msg = http.StatusText(resp.StatusCode)
	}
	retryAfter := 0
	if raw := strings.TrimSpace(resp.Header.Get("Retry-After")); raw != "" {
		if secs, err := strconv.Atoi(raw); err == nil && secs > 0 {
			retryAfter = secs
		}
	}
	return &ChallengeError{Status: resp.StatusCode, Msg: msg, RetryAfter: retryAfter}
}

func (c *ChallengeDNSClient) CheckTXT(ctx context.Context, fqdn string) error {
	return c.CheckAdminTXT(ctx, fqdn, nil)
}

func (c *ChallengeDNSClient) CheckAdminTXT(ctx context.Context, fqdn string, proof *acmeutil.AdminProof) error {
	payload := struct {
		FQDN       string               `json:"fqdn"`
		AdminProof *acmeutil.AdminProof `json:"admin_proof,omitempty"`
	}{FQDN: normalizeFQDN(fqdn), AdminProof: proof}
	err := c.doJSON(ctx, http.MethodPost, "/v1/check", payload, nil, http.StatusOK)
	if err != nil {
		// Older challenge-dns servers without POST /v1/check return 404/405:
		// fall back to direct ACME (Run still enforces 429 backoff on SetTXT).
		var cerr *ChallengeError
		if errors.As(err, &cerr) && (cerr.Status == http.StatusNotFound || cerr.Status == http.StatusMethodNotAllowed) {
			return nil
		}
		return err
	}
	return nil
}

func (c *ChallengeDNSClient) SetTXT(ctx context.Context, fqdn, value string) error {
	return c.SetAdminTXT(ctx, fqdn, value, nil)
}

func (c *ChallengeDNSClient) SetAdminTXT(ctx context.Context, fqdn, value string, proof *acmeutil.AdminProof) error {
	payload := struct {
		FQDN       string               `json:"fqdn"`
		Value      string               `json:"value"`
		AdminProof *acmeutil.AdminProof `json:"admin_proof,omitempty"`
	}{FQDN: normalizeFQDN(fqdn), Value: value, AdminProof: proof}
	return c.doJSON(ctx, http.MethodPost, "/v1/txt", payload, nil, http.StatusCreated, http.StatusOK)
}

func (c *ChallengeDNSClient) DeleteTXT(ctx context.Context, fqdn, value string) error {
	return c.DeleteAdminTXT(ctx, fqdn, value, nil)
}

func (c *ChallengeDNSClient) DeleteAdminTXT(ctx context.Context, fqdn, value string, proof *acmeutil.AdminProof) error {
	payload := struct {
		FQDN       string               `json:"fqdn"`
		Value      string               `json:"value"`
		AdminProof *acmeutil.AdminProof `json:"admin_proof,omitempty"`
	}{FQDN: normalizeFQDN(fqdn), Value: value, AdminProof: proof}
	return c.doJSON(ctx, http.MethodDelete, "/v1/txt", payload, nil, http.StatusNoContent, http.StatusOK)
}

func (c *ChallengeDNSClient) MintEAB(ctx context.Context) (*EABPair, error) {
	var pair EABPair
	if err := c.doJSON(ctx, http.MethodPost, "/v1/eab", nil, &pair, http.StatusCreated, http.StatusOK); err != nil {
		return nil, err
	}
	if strings.TrimSpace(pair.KID) == "" || strings.TrimSpace(pair.HMACB64URL) == "" {
		return nil, &ChallengeError{Status: http.StatusBadGateway, Msg: "challenge DNS returned incomplete EAB credentials"}
	}
	return &pair, nil
}
