package runtime

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/galderwood/hogman/core/join/internal/penlock"
	"github.com/galderwood/hogman/core/join/internal/penlock/verify"
)

const (
	// RevLogWGPort is the dedicated internal WireGuard-only port serving
	// /_hogman/pen-lock/revlog push/pull gossip on tag:server hosts.
	RevLogWGPort = 41645

	// RevLogPath is the exact HTTP path served on RevLogWGPort.
	RevLogPath = "/_hogman/pen-lock/revlog"

	// HostProofPath is the exact HTTP path served on RevLogWGPort for
	// cryptographic cross-pen host proof-of-possession verification.
	HostProofPath = "/_hogman/pen-lock/host-proof"

	// SubPenNotifyPath is the exact HTTP path served on RevLogWGPort for
	// immediate sub-pen membership refresh + session sweep notifications on
	// both unlocked and locked pens.
	SubPenNotifyPath = "/_hogman/subpen/notify"

	// MaxRevLogGetResponseBytes strictly caps GET /_hogman/pen-lock/revlog at 1.5 MiB.
	MaxRevLogGetResponseBytes = 1536 * 1024

	// MaxRevLogPostBodyBytes strictly caps POST /_hogman/pen-lock/revlog at 512 KiB.
	MaxRevLogPostBodyBytes = 512 << 10

	// MaxRevLogEntriesPerPost strictly caps the number of RevocationEntry items
	// accepted in a single POST /_hogman/pen-lock/revlog request (M-6).
	MaxRevLogEntriesPerPost = 128

	revLogPeerTimeout       = 5 * time.Second
	revLogMaxFanOut         = 8
	revLogRateBurst         = 15.0
	revLogRatePerSec        = 5.0
	revLogRateMaxTrackedKey = 4096
)

type revLogPayload struct {
	RevocationEntries []string `json:"revocation_entries"`
}

type revLogPostResponse struct {
	Accepted       int `json:"accepted"`
	AlreadyPresent int `json:"already_present"`
}

type peerTokenBucket struct {
	tokens float64
	last   time.Time
}

type peerRateLimiter struct {
	mu      sync.Mutex
	buckets map[[penlock.PubKeySize]byte]*peerTokenBucket
	now     func() time.Time
}

func newPeerRateLimiter(now func() time.Time) *peerRateLimiter {
	if now == nil {
		now = time.Now
	}
	return &peerRateLimiter{
		buckets: make(map[[penlock.PubKeySize]byte]*peerTokenBucket),
		now:     now,
	}
}

func (l *peerRateLimiter) allow(peer [penlock.PubKeySize]byte) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	b, ok := l.buckets[peer]
	if !ok {
		if len(l.buckets) >= revLogRateMaxTrackedKey {
			// Evict stale entries older than 5 minutes first.
			for k, v := range l.buckets {
				if now.Sub(v.last) > 5*time.Minute {
					delete(l.buckets, k)
				}
			}
			// If still at capacity, evict the single least-recently-seen entry
			// (never clearing the whole map, which would reset active throttles).
			if len(l.buckets) >= revLogRateMaxTrackedKey {
				var oldestKey [penlock.PubKeySize]byte
				var oldestTime time.Time
				first := true
				for k, v := range l.buckets {
					if first || v.last.Before(oldestTime) {
						oldestKey = k
						oldestTime = v.last
						first = false
					}
				}
				if !first {
					delete(l.buckets, oldestKey)
				}
			}
		}
		l.buckets[peer] = &peerTokenBucket{tokens: revLogRateBurst - 1, last: now}
		return true
	}
	elapsed := now.Sub(b.last).Seconds()
	if elapsed > 0 {
		b.tokens += elapsed * revLogRatePerSec
		if b.tokens > revLogRateBurst {
			b.tokens = revLogRateBurst
		}
		b.last = now
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

// NewRevLogHandler builds the dedicated internal WireGuard-only HTTP handler
// for GET/POST /_hogman/pen-lock/revlog on port 41645:
//   - Only serves exact path /_hogman/pen-lock/revlog (404 others, 405 other methods).
//   - Rejects core (isCore == true or nodePub == mgr.CoreNodePubKey()), zero
//     nodePub, or peer resolution failures with 403 Forbidden.
//   - Rate-limits strictly per verified nodePub.
//   - GET returns {"revocation_entries": [...]} capped strictly at 1.5 MiB (503 if exceeded).
//   - POST wraps r.Body with http.MaxBytesReader(512 KiB), decodes strictly,
//     ingests via mgr.IngestRevocationEntries (returning 400/403 on invalid/
//     forged/off-chain/removed-key entries), and returns 200 {"accepted": n, "already_present": m}.
func NewRevLogHandler(
	mgr *Manager,
	resolvePeer func(ctx context.Context, remoteAddr string) (nodePub [32]byte, isCore bool, err error),
) http.Handler {
	return NewRevLogHandlerWithCallback(mgr, resolvePeer, nil)
}

// NewRevLogHandlerWithCallback behaves like NewRevLogHandler and invokes
// onPostSuccess after a valid POST /_hogman/pen-lock/revlog is accepted,
// passing the decoded canonical CBOR entries so hostd can trigger immediate
// session sweeps and control syncs (e.g. when a RevTargetSubPen entry arrives).
func NewRevLogHandlerWithCallback(
	mgr *Manager,
	resolvePeer func(ctx context.Context, remoteAddr string) (nodePub [32]byte, isCore bool, err error),
	onPostSuccess func(entries []penlock.RevocationEntry, accepted int),
) http.Handler {
	var nowFn func() time.Time
	if mgr != nil && mgr.Clock != nil {
		nowFn = mgr.Clock
	}
	limiter := newPeerRateLimiter(nowFn)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != RevLogPath {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			w.Header().Set("Allow", "GET, POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if mgr == nil || resolvePeer == nil {
			http.Error(w, "pen lock unavailable", http.StatusServiceUnavailable)
			return
		}

		nodePub, isCore, err := resolvePeer(r.Context(), r.RemoteAddr)
		if err != nil || isCore || nodePub == ([32]byte{}) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if corePub := mgr.CoreNodePubKey(); corePub != ([32]byte{}) && nodePub == corePub {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if !limiter.allow(nodePub) {
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		if !mgr.IsLocked() || mgr.LockPinViolation() != nil {
			http.Error(w, "pen lock not ready", http.StatusServiceUnavailable)
			return
		}

		switch r.Method {
		case http.MethodGet:
			handleRevLogGet(w, mgr)
		case http.MethodPost:
			handleRevLogPost(w, r, mgr, onPostSuccess)
		}
	})
}

func handleRevLogGet(w http.ResponseWriter, mgr *Manager) {
	entries := mgr.RevocationEntriesBase64()
	if entries == nil {
		entries = []string{}
	}
	body, err := json.Marshal(revLogPayload{RevocationEntries: entries})
	if err != nil {
		http.Error(w, "marshal error", http.StatusInternalServerError)
		return
	}
	if len(body) > MaxRevLogGetResponseBytes {
		http.Error(w, "revocation log exceeds 1.5 MiB response cap", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(body)
}

func handleRevLogPost(w http.ResponseWriter, r *http.Request, mgr *Manager, onPostSuccess func(entries []penlock.RevocationEntry, accepted int)) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxRevLogPostBodyBytes)
	defer r.Body.Close()

	var req revLogPayload
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "invalid JSON payload", http.StatusBadRequest)
		return
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		http.Error(w, "trailing JSON data", http.StatusBadRequest)
		return
	}
	if len(req.RevocationEntries) == 0 {
		http.Error(w, "revocation_entries must be non-empty", http.StatusBadRequest)
		return
	}
	if len(req.RevocationEntries) > MaxRevLogEntriesPerPost {
		http.Error(w, "revocation_entries exceeds per-request cap", http.StatusBadRequest)
		return
	}

	rawEntries := make([][]byte, 0, len(req.RevocationEntries))
	for _, b64 := range req.RevocationEntries {
		if b64 == "" {
			http.Error(w, "empty revocation entry", http.StatusBadRequest)
			return
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(raw) == 0 {
			http.Error(w, "invalid base64 revocation entry", http.StatusBadRequest)
			return
		}
		rawEntries = append(rawEntries, raw)
	}

	accepted, alreadyPresent, err := mgr.IngestRevocationEntries(rawEntries)
	if err != nil {
		http.Error(w, "revocation entry rejected", revLogIngestErrorStatus(err))
		return
	}

	respBytes, err := json.Marshal(revLogPostResponse{
		Accepted:       accepted,
		AlreadyPresent: alreadyPresent,
	})
	if err != nil {
		http.Error(w, "marshal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respBytes)
	if onPostSuccess != nil {
		decoded := make([]penlock.RevocationEntry, 0, len(rawEntries))
		for _, raw := range rawEntries {
			if e, derr := penlock.DecodeRevocationEntry(raw); derr == nil {
				decoded = append(decoded, e)
			}
		}
		onPostSuccess(decoded, accepted)
	}
}

func revLogIngestErrorStatus(err error) int {
	switch {
	case errors.Is(err, ErrLockPinViolation), errors.Is(err, verify.ErrAuthorityNotReady):
		return http.StatusServiceUnavailable
	case errors.Is(err, verify.ErrKeyPermanentlyRemoved),
		errors.Is(err, verify.ErrUnknownAuthorityKey),
		errors.Is(err, verify.ErrOffCanonicalChain),
		errors.Is(err, verify.ErrKeyAddedAUMMismatch),
		errors.Is(err, verify.ErrPenMismatch),
		errors.Is(err, verify.ErrStateIDMismatch),
		errors.Is(err, penlock.ErrInvalidSignature):
		return http.StatusForbidden
	default:
		return http.StatusBadRequest
	}
}

func newWGRevLogHTTPClient(dialWG func(ctx context.Context, network, addr string) (net.Conn, error)) *http.Client {
	tr := &http.Transport{
		DialContext:       dialWG,
		DisableKeepAlives: true,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   revLogPeerTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func revLogURLForIP(ip netip.Addr) string {
	return "http://" + net.JoinHostPort(ip.String(), strconv.Itoa(RevLogWGPort)) + RevLogPath
}

// buildRevLogPostBatches splits encoded revocation entries into JSON request
// bodies strictly <= MaxRevLogPostBodyBytes so long histories never exceed the
// 512 KiB POST cap.
func buildRevLogPostBatches(entries [][]byte) ([][]byte, error) {
	b64Entries := make([]string, 0, len(entries))
	for _, raw := range entries {
		if len(raw) == 0 {
			continue
		}
		b64Entries = append(b64Entries, base64.StdEncoding.EncodeToString(raw))
	}
	if len(b64Entries) == 0 {
		return nil, nil
	}

	var batches [][]byte
	var cur []string
	// Conservative JSON wrapper overhead: `{"revocation_entries":[]}` = 25 bytes.
	const wrapperOverhead = 32
	curBytes := wrapperOverhead

	flush := func() error {
		if len(cur) == 0 {
			return nil
		}
		body, err := json.Marshal(revLogPayload{RevocationEntries: cur})
		if err != nil {
			return err
		}
		if len(body) > MaxRevLogPostBodyBytes {
			return fmt.Errorf("penlock/runtime: single revocation entry exceeds %d-byte POST cap", MaxRevLogPostBodyBytes)
		}
		batches = append(batches, body)
		cur = nil
		curBytes = wrapperOverhead
		return nil
	}

	for _, item := range b64Entries {
		// Each JSON string adds quotes + comma = len(item) + 3 bytes.
		itemCost := len(item) + 3
		if len(cur) > 0 && (len(cur) >= MaxRevLogEntriesPerPost || curBytes+itemCost > MaxRevLogPostBodyBytes) {
			if err := flush(); err != nil {
				return nil, err
			}
		}
		cur = append(cur, item)
		curBytes += itemCost
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return batches, nil
}

// PushRevLogsToServers pushes signed RevocationEntry items directly over
// WireGuard (port 41645, /_hogman/pen-lock/revlog) to every reachable server
// IP in serverIPs without touching pen DNS or the control plane.
func PushRevLogsToServers(
	ctx context.Context,
	dialWG func(ctx context.Context, network, addr string) (net.Conn, error),
	serverIPs []netip.Addr,
	entries [][]byte,
) (succeeded int, failed int) {
	if len(serverIPs) == 0 || len(entries) == 0 {
		return 0, 0
	}
	if dialWG == nil {
		return 0, len(serverIPs)
	}
	batches, err := buildRevLogPostBatches(entries)
	if err != nil || len(batches) == 0 {
		return 0, len(serverIPs)
	}

	client := newWGRevLogHTTPClient(dialWG)
	sem := make(chan struct{}, revLogMaxFanOut)
	var wg sync.WaitGroup
	var mu sync.Mutex

	for _, ip := range serverIPs {
		if !ip.IsValid() {
			mu.Lock()
			failed++
			mu.Unlock()
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(target netip.Addr) {
			defer wg.Done()
			defer func() { <-sem }()

			ok := pushBatchesToPeer(ctx, client, target, batches)
			mu.Lock()
			if ok {
				succeeded++
			} else {
				failed++
			}
			mu.Unlock()
		}(ip)
	}
	wg.Wait()
	return succeeded, failed
}

func pushBatchesToPeer(ctx context.Context, client *http.Client, ip netip.Addr, batches [][]byte) bool {
	targetURL := revLogURLForIP(ip)
	for _, body := range batches {
		peerCtx, cancel := context.WithTimeout(ctx, revLogPeerTimeout)
		req, err := http.NewRequestWithContext(peerCtx, http.MethodPost, targetURL, bytes.NewReader(body))
		if err != nil {
			cancel()
			return false
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			return false
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxControlErrorBodyBytes))
		_ = resp.Body.Close()
		cancel()
		if resp.StatusCode != http.StatusOK {
			return false
		}
	}
	return true
}

// PullRevLogsFromServers pulls RevocationLog chains over WireGuard (port 41645,
// /_hogman/pen-lock/revlog) from reachable server peers and ingests all valid
// entries into m via m.IngestRevocationEntries.
//
// If a server mixes a malformed/invalid entry alongside valid entries, valid
// entries are still ingested individually so a compromised server cannot mask
// live kicks from active owners. Returns an error if serverIPs is non-empty
// and zero servers responded validly.
func (m *Manager) PullRevLogsFromServers(
	ctx context.Context,
	dialWG func(ctx context.Context, network, addr string) (net.Conn, error),
	serverIPs []netip.Addr,
) (pulled int, err error) {
	if m == nil {
		return 0, verify.ErrAuthorityNotReady
	}
	if !m.IsLocked() {
		return 0, verify.ErrAuthorityNotReady
	}
	if vErr := m.LockPinViolation(); vErr != nil {
		return 0, vErr
	}
	if len(serverIPs) == 0 {
		return 0, nil
	}
	if dialWG == nil {
		return 0, errors.New("penlock/runtime: nil dialWG function")
	}

	client := newWGRevLogHTTPClient(dialWG)
	var (
		succeededPeers int
		lastErr        error
	)

	for _, ip := range serverIPs {
		if !ip.IsValid() {
			lastErr = errors.New("penlock/runtime: invalid server IP")
			continue
		}
		rawEntries, fetchErr := pullEntriesFromPeer(ctx, client, ip)
		if fetchErr != nil {
			lastErr = fetchErr
			continue
		}
		succeededPeers++
		if len(rawEntries) == 0 {
			continue
		}
		accepted, _, ingestErr := m.IngestRevocationEntries(rawEntries)
		if ingestErr == nil {
			pulled += accepted
			continue
		}
		// Fallback to entry-by-entry ingestion so a compromised peer appending
		// one invalid entry cannot suppress valid revocations from active owners.
		for _, single := range rawEntries {
			n, _, singleErr := m.IngestRevocationEntries([][]byte{single})
			if singleErr == nil {
				pulled += n
			}
		}
	}

	if succeededPeers == 0 {
		if lastErr != nil {
			return 0, fmt.Errorf("penlock/runtime: failed to pull revlogs from all %d server(s): %w", len(serverIPs), lastErr)
		}
		return 0, fmt.Errorf("penlock/runtime: failed to pull revlogs from all %d server(s)", len(serverIPs))
	}
	return pulled, nil
}

// PeekRevLogsFromServers fetches RevocationLog entries over WireGuard (port
// 41645, /_hogman/pen-lock/revlog) from reachable server peers and validates
// each entry's schema, chain header, active authority key, and Ed25519
// signature against a read-only copy of m's AuthoritySnapshot WITHOUT calling
// IngestRevocationEntries or mutating PinState.
//
// Used by lookup-remove-key and stolen-mode remove-key so unreviewed entries
// signed by a compromised authority key can be inspected (and selectively
// carried forward only when explicitly confirmed) without poisoning local
// PinState before the compromised key is removed.
func (m *Manager) PeekRevLogsFromServers(
	ctx context.Context,
	dialWG func(ctx context.Context, network, addr string) (net.Conn, error),
	serverIPs []netip.Addr,
) ([][]byte, error) {
	if m == nil {
		return nil, verify.ErrAuthorityNotReady
	}
	_, snap, _, err := m.Snapshots()
	if err != nil {
		return nil, err
	}
	if len(serverIPs) == 0 {
		return nil, nil
	}
	if dialWG == nil {
		return nil, errors.New("penlock/runtime: nil dialWG function")
	}

	client := newWGRevLogHTTPClient(dialWG)
	nowUnix := m.nowUnix()
	seen := make(map[[penlock.HashSize]byte]struct{})
	var (
		validEntries   [][]byte
		succeededPeers int
		lastErr        error
	)

	for _, ip := range serverIPs {
		if !ip.IsValid() {
			lastErr = errors.New("penlock/runtime: invalid server IP")
			continue
		}
		rawEntries, fetchErr := pullEntriesFromPeer(ctx, client, ip)
		if fetchErr != nil {
			lastErr = fetchErr
			continue
		}
		succeededPeers++
		for _, raw := range rawEntries {
			if len(raw) == 0 {
				continue
			}
			h := penlock.HashCanonicalEntry(raw)
			if _, dup := seen[h]; dup {
				continue
			}
			if _, _, verr := verify.ApplyRevocationEntry(snap, verify.NewRevocationState(), raw, nowUnix); verr != nil {
				continue
			}
			seen[h] = struct{}{}
			validEntries = append(validEntries, bytes.Clone(raw))
		}
	}

	if succeededPeers == 0 {
		if lastErr != nil {
			return nil, fmt.Errorf("penlock/runtime: failed to peek revlogs from all %d server(s): %w", len(serverIPs), lastErr)
		}
		return nil, fmt.Errorf("penlock/runtime: failed to peek revlogs from all %d server(s)", len(serverIPs))
	}
	return validEntries, nil
}

func pullEntriesFromPeer(ctx context.Context, client *http.Client, ip netip.Addr) ([][]byte, error) {
	peerCtx, cancel := context.WithTimeout(ctx, revLogPeerTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(peerCtx, http.MethodGet, revLogURLForIP(ip), nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if err := checkNoRedirectStatus(resp); err != nil {
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxRevLogGetResponseBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > MaxRevLogGetResponseBytes {
		return nil, fmt.Errorf("%w: revlog GET exceeded %d bytes", ErrResponseTooLarge, MaxRevLogGetResponseBytes)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("penlock/runtime: revlog GET returned HTTP %d", resp.StatusCode)
	}

	var payload revLogPayload
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&payload); err != nil {
		return nil, fmt.Errorf("penlock/runtime: decode revlog GET response: %w", err)
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("penlock/runtime: trailing data in revlog GET response")
	}

	rawEntries := make([][]byte, 0, len(payload.RevocationEntries))
	for _, b64 := range payload.RevocationEntries {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(raw) == 0 {
			continue
		}
		rawEntries = append(rawEntries, raw)
	}
	return rawEntries, nil
}

func subPenNotifyURLForIP(ip netip.Addr) string {
	return "http://" + net.JoinHostPort(ip.Unmap().String(), strconv.Itoa(RevLogWGPort)) + SubPenNotifyPath
}

// PushSubPenNotifyToPeers sends best-effort POST /_hogman/subpen/notify
// notifications over WireGuard port 41645 to online server peers so they
// immediately refresh sub-pen membership/policies and sweep revoked sessions.
func PushSubPenNotifyToPeers(
	ctx context.Context,
	dialWG func(ctx context.Context, network, addr string) (net.Conn, error),
	serverIPs []netip.Addr,
) int {
	if dialWG == nil || len(serverIPs) == 0 {
		return 0
	}
	client := newWGRevLogHTTPClient(dialWG)
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		notified int
	)
	sem := make(chan struct{}, revLogMaxFanOut)
	for _, ip := range serverIPs {
		if !ip.IsValid() {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(peerIP netip.Addr) {
			defer wg.Done()
			defer func() { <-sem }()
			peerCtx, cancel := context.WithTimeout(ctx, revLogPeerTimeout)
			defer cancel()
			req, err := http.NewRequestWithContext(peerCtx, http.MethodPost, subPenNotifyURLForIP(peerIP), nil)
			if err != nil {
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusOK {
				mu.Lock()
				notified++
				mu.Unlock()
			}
		}(ip)
	}
	wg.Wait()
	return notified
}
