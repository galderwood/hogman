package ratelimit

import (
	"net/netip"
	"strings"
	"sync"
	"time"
)

const DefaultMaxKeys = 1024

type bucket struct {
	hits []time.Time
	last time.Time
}

// Window is a concurrency-safe, bounded-memory sliding-window rate limiter.
// It supports both one-step Allow (for public HTTP endpoints) and two-phase
// Check+Record (so failed upstream calls do not consume budget).
//
// Empty keys are pruned on lookup and expired keys are swept before LRU
// eviction whenever the key cap is reached.
type Window[K comparable] struct {
	mu          sync.Mutex
	limit       int
	window      time.Duration
	maxKeys     int
	evictOnFull bool
	entries     map[K]*bucket
}

func NewWindow[K comparable](limit int, window time.Duration, maxKeys int) *Window[K] {
	if maxKeys <= 0 {
		maxKeys = DefaultMaxKeys
	}
	return &Window[K]{
		limit:       limit,
		window:      window,
		maxKeys:     maxKeys,
		evictOnFull: true,
		entries:     map[K]*bucket{},
	}
}

// NewStrictWindow returns a bounded sliding-window limiter that sweeps
// expired entries when full and fails closed (instead of evicting an active
// throttled key) if maxKeys active buckets are already present.
func NewStrictWindow[K comparable](limit int, window time.Duration, maxKeys int) *Window[K] {
	w := NewWindow[K](limit, window, maxKeys)
	w.evictOnFull = false
	return w
}

// Check prunes expired hits for key and reports whether another hit is
// permitted against the limiter's configured limit without recording one.
func (w *Window[K]) Check(key K, now time.Time) (ok bool, retryAfter int) {
	return w.CheckLimit(key, w.limit, now)
}

// CheckLimit is like Check with a caller-supplied limit (useful when limits
// are configured dynamically on the caller). When denied, retryAfter is the
// number of seconds (at least 1) until the oldest in-window hit expires.
func (w *Window[K]) CheckLimit(key K, limit int, now time.Time) (ok bool, retryAfter int) {
	if limit <= 0 || w.window <= 0 {
		return true, 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.checkLocked(key, limit, now)
}

// Record records a hit for key at now, sweeping expired entries and evicting
// the least-recently-touched key if the map is at maxKeys.
func (w *Window[K]) Record(key K, now time.Time) {
	if w.limit <= 0 || w.window <= 0 {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.recordLocked(key, now)
}

// Allow atomically checks the window for key and records a hit if allowed.
func (w *Window[K]) Allow(key K, now time.Time) (ok bool, retryAfter int) {
	if w.limit <= 0 || w.window <= 0 {
		return true, 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if ok, retryAfter = w.checkLocked(key, w.limit, now); !ok {
		return false, retryAfter
	}
	w.recordLocked(key, now)
	return true, 0
}

// Reserve atomically checks limit and records a tentative hit at now so
// concurrent callers cannot burst past limit while a downstream operation is in
// flight. Call the returned release function if the downstream operation fails
// and should not consume quota; release is safe to call at most once.
func (w *Window[K]) Reserve(key K, limit int, now time.Time) (ok bool, retryAfter int, release func()) {
	if limit <= 0 || w.window <= 0 {
		return true, 0, func() {}
	}
	w.mu.Lock()
	if ok, retryAfter = w.checkLocked(key, limit, now); !ok {
		w.mu.Unlock()
		return false, retryAfter, nil
	}
	w.recordLocked(key, now)
	w.mu.Unlock()
	var once sync.Once
	return true, 0, func() {
		once.Do(func() {
			w.mu.Lock()
			defer w.mu.Unlock()
			b, exists := w.entries[key]
			if !exists {
				return
			}
			for i := len(b.hits) - 1; i >= 0; i-- {
				if b.hits[i].Equal(now) {
					b.hits = append(b.hits[:i], b.hits[i+1:]...)
					break
				}
			}
			if len(b.hits) == 0 {
				delete(w.entries, key)
			}
		})
	}
}

// Len returns the number of keys currently tracked in the limiter.
func (w *Window[K]) Len() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.entries)
}

func (w *Window[K]) pruneBucket(b *bucket, now time.Time) {
	kept := b.hits[:0]
	for _, t := range b.hits {
		if now.Sub(t) < w.window {
			kept = append(kept, t)
		}
	}
	b.hits = kept
}

func (w *Window[K]) sweepExpiredLocked(now time.Time) {
	for k, b := range w.entries {
		w.pruneBucket(b, now)
		if len(b.hits) == 0 {
			delete(w.entries, k)
		}
	}
}

func (w *Window[K]) checkLocked(key K, limit int, now time.Time) (bool, int) {
	b, ok := w.entries[key]
	if !ok {
		if !w.evictOnFull && len(w.entries) >= w.maxKeys {
			w.sweepExpiredLocked(now)
			if len(w.entries) >= w.maxKeys {
				var earliest time.Time
				for _, existing := range w.entries {
					if len(existing.hits) > 0 && (earliest.IsZero() || existing.hits[0].Before(earliest)) {
						earliest = existing.hits[0]
					}
				}
				secs := 1
				if !earliest.IsZero() {
					rem := earliest.Add(w.window).Sub(now)
					if s := int((rem + time.Second - 1) / time.Second); s > 1 {
						secs = s
					}
				}
				return false, secs
			}
		}
		return true, 0
	}
	w.pruneBucket(b, now)
	if len(b.hits) == 0 {
		delete(w.entries, key)
		return true, 0
	}
	b.last = now
	if len(b.hits) >= limit {
		rem := b.hits[0].Add(w.window).Sub(now)
		secs := int((rem + time.Second - 1) / time.Second)
		if secs < 1 {
			secs = 1
		}
		return false, secs
	}
	return true, 0
}

func (w *Window[K]) recordLocked(key K, now time.Time) {
	if b, ok := w.entries[key]; ok {
		w.pruneBucket(b, now)
		b.hits = append(b.hits, now)
		b.last = now
		return
	}
	maxKeys := w.maxKeys
	if maxKeys <= 0 {
		maxKeys = DefaultMaxKeys
	}
	if len(w.entries) >= maxKeys {
		w.sweepExpiredLocked(now)
	}
	if len(w.entries) >= maxKeys {
		if !w.evictOnFull {
			return
		}
		// Prefer evicting the least-recently-used non-saturated key so a spray
		// of 1-hit spoofed keys cannot evict an actively rate-limited attacker.
		var oldestKey K
		var oldestAt time.Time
		oldestSat := true
		first := true
		for k, b := range w.entries {
			sat := w.limit > 0 && len(b.hits) >= w.limit
			if first || (!sat && oldestSat) || (sat == oldestSat && b.last.Before(oldestAt)) {
				first = false
				oldestKey = k
				oldestAt = b.last
				oldestSat = sat
			}
		}
		if !first {
			delete(w.entries, oldestKey)
		}
	}
	w.entries[key] = &bucket{
		hits: []time.Time{now},
		last: now,
	}
}

// Key normalizes an IP address into a rate-limit bucket key (IPv4 exact, IPv6 /64).
func Key(raw string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return raw
	}
	a = a.Unmap()
	if a.Is6() {
		return netip.PrefixFrom(a, 64).Masked().String()
	}
	return a.String()
}

// CoarseIPv6Key returns the /48 prefix for an IPv6 address, or "" for IPv4 or
// unparseable inputs, so attackers rotating across /64 subnets within one /48
// allocation still share a coarse bucket.
func CoarseIPv6Key(raw string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	a = a.Unmap()
	if a.Is6() {
		return netip.PrefixFrom(a, 48).Masked().String()
	}
	return ""
}
