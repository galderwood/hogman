package hostd

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/galderwood/hogman/core/join/internal/peerstatus"
	"github.com/galderwood/hogman/core/join/internal/penlock"
	penlockrt "github.com/galderwood/hogman/core/join/internal/penlock/runtime"
)

const (
	hostProofTTL                  = 30 * time.Second
	maxHostProofEntries           = 32
	maxHostProofBodyBytes         = 4096
	hostProofRateBurst            = 12.0
	hostProofRatePerSec           = 2.0
	hostProofMaxTrackedIPs        = 1024
	hostProofRateEntryTTL         = 5 * time.Minute
	maxHostProofConcurrent        = 24
	maxHostProofPerPeerConcurrent = 2
)

type hostProofRateBucket struct {
	tokens float64
	last   time.Time
}

type hostProofIPRateLimiter struct {
	mu      sync.Mutex
	nowFn   func() time.Time
	buckets map[netip.Addr]*hostProofRateBucket
}

func newHostProofIPRateLimiter(nowFn func() time.Time) *hostProofIPRateLimiter {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &hostProofIPRateLimiter{
		nowFn:   nowFn,
		buckets: make(map[netip.Addr]*hostProofRateBucket),
	}
}

func (l *hostProofIPRateLimiter) allow(ip netip.Addr) bool {
	if l == nil || !ip.IsValid() {
		return false
	}
	now := l.nowFn()
	l.mu.Lock()
	defer l.mu.Unlock()

	b, ok := l.buckets[ip]
	if !ok {
		if len(l.buckets) >= hostProofMaxTrackedIPs {
			for k, existing := range l.buckets {
				if now.Sub(existing.last) >= hostProofRateEntryTTL {
					delete(l.buckets, k)
				}
			}
			if len(l.buckets) >= hostProofMaxTrackedIPs {
				var (
					evictKey  netip.Addr
					evictLast time.Time
					hasEvict  bool
				)
				for k, existing := range l.buckets {
					if !hasEvict || existing.last.Before(evictLast) {
						evictKey = k
						evictLast = existing.last
						hasEvict = true
					}
				}
				if hasEvict {
					delete(l.buckets, evictKey)
				}
			}
		}
		b = &hostProofRateBucket{tokens: hostProofRateBurst, last: now}
		l.buckets[ip] = b
	} else {
		if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
			b.tokens += elapsed * hostProofRatePerSec
			if b.tokens > hostProofRateBurst {
				b.tokens = hostProofRateBurst
			}
		}
		b.last = now
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

var (
	// ErrInvalidHostProofNonce indicates a malformed host-proof challenge nonce.
	ErrInvalidHostProofNonce = errors.New("hostd: valid 64-hex nonce is required")
)

type hostProofEntry struct {
	primaryZone   string
	primaryPubHex string
	targetZone    string
	targetPubHex  string
	expiresAt     time.Time
}

type hostProofStore struct {
	mu      sync.Mutex
	nowFn   func() time.Time
	entries map[string]hostProofEntry
}

func newHostProofStore(nowFn func() time.Time) *hostProofStore {
	if nowFn == nil {
		nowFn = time.Now
	}
	return &hostProofStore{
		nowFn:   nowFn,
		entries: make(map[string]hostProofEntry),
	}
}

func (s *hostProofStore) now() time.Time {
	if s == nil || s.nowFn == nil {
		return time.Now()
	}
	return s.nowFn()
}

func (s *hostProofStore) pruneLocked(now time.Time) {
	for k, e := range s.entries {
		if !now.Before(e.expiresAt) {
			delete(s.entries, k)
		}
	}
}

func (s *hostProofStore) arm(nonceHex string, entry hostProofEntry) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneLocked(now)
	if _, exists := s.entries[nonceHex]; !exists && len(s.entries) >= maxHostProofEntries {
		var (
			oldestKey string
			oldestExp time.Time
			hasOldest bool
		)
		for k, e := range s.entries {
			if !hasOldest || e.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = e.expiresAt
				hasOldest = true
			}
		}
		if hasOldest {
			delete(s.entries, oldestKey)
		}
	}
	entry.expiresAt = now.Add(hostProofTTL)
	s.entries[nonceHex] = entry
}

func (s *hostProofStore) consume(nonceHex string) (hostProofEntry, bool) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[nonceHex]
	if ok {
		delete(s.entries, nonceHex)
	}
	s.pruneLocked(now)
	if !ok || !now.Before(e.expiresAt) {
		return hostProofEntry{}, false
	}
	return e, true
}

func parseStrictHostProofNonce(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if len(s) != 64 {
		return "", ErrInvalidHostProofNonce
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return "", ErrInvalidHostProofNonce
	}
	return s, nil
}

type hostProofVerifyReq struct {
	Nonce string `json:"nonce"`
}

type hostProofVerifyResp struct {
	OK                   bool   `json:"ok"`
	PrimaryZone          string `json:"primary_zone"`
	PrimaryNodePubKeyHex string `json:"primary_node_pubkey_hex"`
	TargetZone           string `json:"target_zone"`
	TargetNodePubKeyHex  string `json:"target_node_pubkey_hex"`
}

func makeHostProofPeerAuthorizer(rt PenRuntime, nowFn func() time.Time) func(ctx context.Context, remoteAddr string) error {
	if nowFn == nil {
		nowFn = time.Now
	}
	var (
		syncMu   sync.Mutex
		lastSync time.Time
		inFlight chan struct{}
	)
	tryOnDemandSync := func(reqCtx context.Context) bool {
		if reqCtx == nil {
			reqCtx = context.Background()
		}
		syncMu.Lock()
		if waitCh := inFlight; waitCh != nil {
			// Coalesce concurrent callers onto the in-flight sync so simultaneous
			// legitimate requests wait for fresh state without consuming cooldowns.
			syncMu.Unlock()
			select {
			case <-waitCh:
				return true
			case <-reqCtx.Done():
				return false
			}
		}
		now := nowFn()
		if !lastSync.IsZero() && now.Sub(lastSync) < consoleOnDemandSyncInterval {
			syncMu.Unlock()
			return false
		}
		lastSync = now
		done := make(chan struct{})
		inFlight = done
		syncMu.Unlock()

		// Isolate the sync from the triggering caller's cancellation so a rogue
		// peer dropping TCP after 1ms cannot abort a real sync while consuming
		// the 10-second cooldown.
		syncCtx, cancel := context.WithTimeout(context.WithoutCancel(reqCtx), consoleOnDemandSyncTimeout)
		go func() {
			defer func() {
				cancel()
				syncMu.Lock()
				inFlight = nil
				syncMu.Unlock()
				close(done)
			}()
			_ = rt.SyncPenLock(syncCtx)
		}()

		select {
		case <-done:
			return true
		case <-reqCtx.Done():
			return false
		}
	}
	return func(ctx context.Context, remoteAddr string) error {
		if rt == nil {
			return errors.New("hostd: pen runtime unavailable")
		}
		lookup := rt.PeerLookup()
		if lookup == nil {
			return errors.New("hostd: peer lookup unavailable")
		}
		remoteIP, err := parseRemoteIP(remoteAddr)
		if err != nil {
			return err
		}
		if remoteIP == peerstatus.PenCoreIPv4 {
			return errors.New("hostd: shared core IP cannot verify host proof")
		}

		verifier := rt.PenLockVerifier()
		locked := verifier != nil && verifier.IsLocked()
		var corePub [penlock.PubKeySize]byte
		if locked {
			if err := checkLockPinViolation(verifier); err != nil {
				return err
			}
			corePub = verifier.CoreNodePubKey()
		}

		qctx, cancel := context.WithTimeout(ctx, consolePeerLookupTimeout)
		st, who, err := lookup(qctx, remoteAddr)
		cancel()
		if err != nil {
			return err
		}
		nodePub, err := verifyPeerNetmapAndWhoIs(st, who, remoteIP, corePub)
		if err != nil {
			return err
		}
		if !locked {
			return nil
		}

		nowUnix := nowFn().Unix()
		if _, err := verifier.VerifyShareCaller(nodePub, nowUnix); err == nil {
			return nil
		} else if !isRetryablePenLockAuthErr(err) {
			return err
		}

		if tryOnDemandSync(ctx) {
			if err := checkLockPinViolation(verifier); err != nil {
				return err
			}
			_, err = verifier.VerifyShareCaller(nodePub, nowFn().Unix())
			return err
		}
		if ctx != nil && ctx.Err() != nil {
			return ctx.Err()
		}
		if err := checkLockPinViolation(verifier); err != nil {
			return err
		}
		_, err = verifier.VerifyShareCaller(nodePub, nowFn().Unix())
		return err
	}
}

func newHostProofHTTPHandler(
	store *hostProofStore,
	authorizePeer func(ctx context.Context, remoteAddr string) error,
) http.Handler {
	var nowFn func() time.Time
	if store != nil {
		nowFn = store.now
	}
	limiter := newHostProofIPRateLimiter(nowFn)
	sem := make(chan struct{}, maxHostProofConcurrent)
	var peerConcMu sync.Mutex
	peerInFlight := make(map[netip.Addr]int)
	acquirePeerSlot := func(ip netip.Addr) bool {
		peerConcMu.Lock()
		defer peerConcMu.Unlock()
		if peerInFlight[ip] >= maxHostProofPerPeerConcurrent {
			return false
		}
		peerInFlight[ip]++
		return true
	}
	releasePeerSlot := func(ip netip.Addr) {
		peerConcMu.Lock()
		if n := peerInFlight[ip]; n <= 1 {
			delete(peerInFlight, ip)
		} else {
			peerInFlight[ip] = n - 1
		}
		peerConcMu.Unlock()
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != penlockrt.HostProofPath {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeHostProofJSON(w, http.StatusMethodNotAllowed, map[string]any{
				"ok":    false,
				"error": "method not allowed",
			})
			return
		}
		if store == nil || authorizePeer == nil {
			writeHostProofJSON(w, http.StatusServiceUnavailable, map[string]any{
				"ok":    false,
				"error": "host proof verification unavailable",
			})
			return
		}
		remoteIP, err := parseRemoteIP(r.RemoteAddr)
		if err != nil {
			writeHostProofJSON(w, http.StatusForbidden, map[string]any{
				"ok":    false,
				"error": "forbidden",
			})
			return
		}
		if !limiter.allow(remoteIP) {
			w.Header().Set("Retry-After", "1")
			writeHostProofJSON(w, http.StatusTooManyRequests, map[string]any{
				"ok":    false,
				"error": "rate limit exceeded",
			})
			return
		}
		if !acquirePeerSlot(remoteIP) {
			w.Header().Set("Retry-After", "1")
			writeHostProofJSON(w, http.StatusServiceUnavailable, map[string]any{
				"ok":    false,
				"error": "service busy",
			})
			return
		}
		defer releasePeerSlot(remoteIP)
		select {
		case sem <- struct{}{}:
			defer func() { <-sem }()
		default:
			w.Header().Set("Retry-After", "1")
			writeHostProofJSON(w, http.StatusServiceUnavailable, map[string]any{
				"ok":    false,
				"error": "service busy",
			})
			return
		}
		if err := authorizePeer(r.Context(), r.RemoteAddr); err != nil {
			writeHostProofJSON(w, http.StatusForbidden, map[string]any{
				"ok":    false,
				"error": "forbidden",
			})
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, maxHostProofBodyBytes)
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		var req hostProofVerifyReq
		if err := dec.Decode(&req); err != nil {
			writeHostProofJSON(w, http.StatusBadRequest, map[string]any{
				"ok":    false,
				"error": "invalid request body",
			})
			return
		}
		if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
			writeHostProofJSON(w, http.StatusBadRequest, map[string]any{
				"ok":    false,
				"error": "unexpected trailing data",
			})
			return
		}
		nonceHex, err := parseStrictHostProofNonce(req.Nonce)
		if err != nil {
			writeHostProofJSON(w, http.StatusBadRequest, map[string]any{
				"ok":    false,
				"error": err.Error(),
			})
			return
		}

		entry, ok := store.consume(nonceHex)
		if !ok {
			writeHostProofJSON(w, http.StatusNotFound, map[string]any{
				"ok":    false,
				"error": "host proof not found or expired",
			})
			return
		}
		writeHostProofJSON(w, http.StatusOK, hostProofVerifyResp{
			OK:                   true,
			PrimaryZone:          entry.primaryZone,
			PrimaryNodePubKeyHex: entry.primaryPubHex,
			TargetZone:           entry.targetZone,
			TargetNodePubKeyHex:  entry.targetPubHex,
		})
	})
}

func writeHostProofJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ArmCrossPenHostProof arms a single-use, 30-second host proof-of-possession
// challenge on the targetZone pen runner belonging to THIS exact hostd daemon.
// The caller's targetPen agent subsequently redeems the nonce directly over
// WireGuard :41645 against targetZone's verified peer IPv4 to cryptographically
// prove that primaryPen's console and targetZone's node live on the same hostd.
func (d *Daemon) ArmCrossPenHostProof(ctx context.Context, targetZone, nonceHex string) (string, error) {
	if d == nil {
		return "", ErrDaemonClosed
	}
	if ctx != nil && ctx.Err() != nil {
		return "", ctx.Err()
	}
	normNonce, err := parseStrictHostProofNonce(nonceHex)
	if err != nil {
		return "", err
	}
	normTarget, err := lifecycleNormalizeZone(targetZone)
	if err != nil {
		return "", err
	}

	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return "", ErrDaemonClosed
	}
	var primaryZone string
	if d.state != nil {
		primaryZone = d.state.PrimaryPen
	}
	primaryRunner := d.runners[primaryZone]
	targetRunner := d.runners[normTarget]
	d.mu.RUnlock()

	if primaryZone == "" || primaryRunner == nil || primaryRunner.runtime == nil {
		return "", ErrConsoleRequiresPrimaryPen
	}
	if targetRunner == nil || targetRunner.runtime == nil || targetRunner.proofs == nil {
		return "", fmt.Errorf("%w: %s", ErrPenNotFound, normTarget)
	}

	var zeroPub [penlock.PubKeySize]byte
	primaryPub, err := primaryRunner.runtime.NodePublicKey()
	if err != nil || primaryPub == zeroPub {
		if err == nil {
			err = errors.New("hostd: primary node public key unavailable")
		}
		return "", err
	}
	targetPub, err := targetRunner.runtime.NodePublicKey()
	if err != nil || targetPub == zeroPub {
		if err == nil {
			err = errors.New("hostd: target node public key unavailable")
		}
		return "", err
	}

	primaryPubHex := hex.EncodeToString(primaryPub[:])
	targetPubHex := hex.EncodeToString(targetPub[:])
	targetRunner.proofs.arm(normNonce, hostProofEntry{
		primaryZone:   primaryZone,
		primaryPubHex: primaryPubHex,
		targetZone:    normTarget,
		targetPubHex:  targetPubHex,
	})
	return targetPubHex, nil
}
