package share

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/galderwood/hogman/core/join/internal/penlock"
)

// ForceCloseConn tears down c immediately without blocking on crypto/tls's
// 5-second closeNotify write deadline for a stalled peer. When c is a *tls.Conn
// with an underlying NetConn, the underlying socket is closed first so the TLS
// Close returns immediately.
func ForceCloseConn(c net.Conn) {
	if c == nil {
		return
	}
	if tc, ok := c.(*tls.Conn); ok {
		if underlying := tc.NetConn(); underlying != nil {
			_ = underlying.Close()
		}
	}
	_ = c.Close()
}

// TrackedSession represents one active HTTP, SSE/streaming, or hijacked
// WebSocket session on a share or console route. Terminating the session
// cancels its request context and closes all tracked client and upstream
// network connections immediately.
type TrackedSession struct {
	tracker *SessionTracker
	id      uint64
	route   string

	mu              sync.Mutex
	subPen          string
	nodePub         [penlock.PubKeySize]byte
	memberID        string
	cancel          context.CancelFunc
	closers         []func()
	upstreamClosers []func()
	closed          bool
	finished        bool
}

// AddCloser registers a connection close callback with this session. If the
// session was already terminated, fn is invoked immediately. If the session
// already completed normally, fn is ignored.
func (s *TrackedSession) AddCloser(fn func()) {
	if s == nil || fn == nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		fn()
		return
	}
	if s.finished {
		s.mu.Unlock()
		return
	}
	s.closers = append(s.closers, fn)
	s.mu.Unlock()
}

// AddUpstreamCloser registers a pooled upstream connection close callback with
// this session. Unlike client connection closers, upstream closers are cleared
// when the request finishes normally so a concurrent Sweep snapshot cannot tear
// down a keep-alive upstream connection already returned to http.Transport.
func (s *TrackedSession) AddUpstreamCloser(fn func()) {
	if s == nil || fn == nil {
		return
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		fn()
		return
	}
	if s.finished {
		s.mu.Unlock()
		return
	}
	s.upstreamClosers = append(s.upstreamClosers, fn)
	s.mu.Unlock()
}

// BindPeer associates a verified WireGuard peer public key and optional
// member ID with an already-registered session. If the session has already
// been terminated or finished, BindPeer returns false.
func (s *TrackedSession) BindPeer(nodePub [penlock.PubKeySize]byte, memberID string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	if s.closed || s.finished {
		s.mu.Unlock()
		return false
	}
	s.nodePub = nodePub
	s.memberID = memberID
	s.mu.Unlock()
	if s.tracker != nil {
		s.tracker.updatePeer(s, nodePub, memberID)
	}
	return true
}

// BindRoutePeer associates a sub-pen scope, optional WireGuard peer public key,
// and member identifier (UUIDv7 on locked pens, handle on unlocked pens) with
// an already-registered session so route-aware Sweep can evict it immediately.
func (s *TrackedSession) BindRoutePeer(subPen string, nodePub [penlock.PubKeySize]byte, memberID string) bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	if s.closed || s.finished {
		s.mu.Unlock()
		return false
	}
	if subPen != "" {
		s.subPen = subPen
	}
	if nodePub != ([penlock.PubKeySize]byte{}) {
		s.nodePub = nodePub
	}
	if memberID != "" {
		s.memberID = memberID
	}
	curPub := s.nodePub
	curMember := s.memberID
	s.mu.Unlock()
	if s.tracker != nil {
		s.tracker.updatePeer(s, curPub, curMember)
	}
	return true
}

// Terminate cancels this session's request context and closes all associated
// client and upstream connections at most once. If the session already finished
// normally (removed from tracker), Terminate is a no-op so pooled upstream
// connections returned to http.Transport are never disrupted.
func (s *TrackedSession) Terminate() {
	_ = s.terminate()
}

func (s *TrackedSession) terminate() bool {
	if s == nil {
		return false
	}
	s.mu.Lock()
	if s.closed || s.finished {
		s.mu.Unlock()
		return false
	}
	s.closed = true
	cancel := s.cancel
	closers := s.closers
	upstreamClosers := s.upstreamClosers
	s.closers = nil
	s.upstreamClosers = nil
	s.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	for _, fn := range closers {
		if fn != nil {
			fn()
		}
	}
	for _, fn := range upstreamClosers {
		if fn != nil {
			fn()
		}
	}
	return true
}

// SessionTracker tracks active share and console sessions (including hijacked
// WebSockets and long-lived streams) keyed by route FQDN, peer node public
// key, and member ID so StopShare, Pen Lock revocations, and lock-pin
// violations terminate active sessions immediately.
type SessionTracker struct {
	nextID atomic.Uint64

	mu       sync.Mutex
	sessions map[uint64]*TrackedSession
	byRoute  map[string]map[uint64]*TrackedSession
	byPeer   map[[penlock.PubKeySize]byte]map[uint64]*TrackedSession
	byMember map[string]map[uint64]*TrackedSession
}

// NewSessionTracker constructs a new empty SessionTracker.
func NewSessionTracker() *SessionTracker {
	return &SessionTracker{
		sessions: make(map[uint64]*TrackedSession),
		byRoute:  make(map[string]map[uint64]*TrackedSession),
		byPeer:   make(map[[penlock.PubKeySize]byte]map[uint64]*TrackedSession),
		byMember: make(map[string]map[uint64]*TrackedSession),
	}
}

// Register adds a new active session to the tracker and returns its handle
// along with an idempotent unregister callback to defer when ServeHTTP returns.
func (t *SessionTracker) Register(route string, cancel context.CancelFunc, connClose func()) (*TrackedSession, func()) {
	if t == nil {
		return nil, func() {}
	}
	id := t.nextID.Add(1)
	s := &TrackedSession{
		tracker: t,
		id:      id,
		route:   route,
		cancel:  cancel,
	}
	if connClose != nil {
		s.closers = append(s.closers, connClose)
	}

	t.mu.Lock()
	t.sessions[id] = s
	if route != "" {
		m := t.byRoute[route]
		if m == nil {
			m = make(map[uint64]*TrackedSession)
			t.byRoute[route] = m
		}
		m[id] = s
	}
	t.mu.Unlock()

	var once sync.Once
	unregister := func() {
		once.Do(func() {
			t.remove(s)
		})
	}
	return s, unregister
}

func (t *SessionTracker) updatePeer(s *TrackedSession, nodePub [penlock.PubKeySize]byte, memberID string) {
	if t == nil || s == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.sessions[s.id]; !ok {
		return
	}
	if nodePub != ([penlock.PubKeySize]byte{}) {
		m := t.byPeer[nodePub]
		if m == nil {
			m = make(map[uint64]*TrackedSession)
			t.byPeer[nodePub] = m
		}
		m[s.id] = s
	}
	if memberID != "" {
		m := t.byMember[memberID]
		if m == nil {
			m = make(map[uint64]*TrackedSession)
			t.byMember[memberID] = m
		}
		m[s.id] = s
	}
}

func (t *SessionTracker) remove(s *TrackedSession) {
	if t == nil || s == nil {
		return
	}
	s.mu.Lock()
	nodePub := s.nodePub
	memberID := s.memberID
	s.finished = true
	s.upstreamClosers = nil
	s.closers = nil
	s.mu.Unlock()

	t.mu.Lock()
	delete(t.sessions, s.id)
	if s.route != "" {
		if m := t.byRoute[s.route]; m != nil {
			delete(m, s.id)
			if len(m) == 0 {
				delete(t.byRoute, s.route)
			}
		}
	}
	if nodePub != ([penlock.PubKeySize]byte{}) {
		if m := t.byPeer[nodePub]; m != nil {
			delete(m, s.id)
			if len(m) == 0 {
				delete(t.byPeer, nodePub)
			}
		}
	}
	if memberID != "" {
		if m := t.byMember[memberID]; m != nil {
			delete(m, s.id)
			if len(m) == 0 {
				delete(t.byMember, memberID)
			}
		}
	}
	t.mu.Unlock()
}

// CloseRoute immediately terminates all active sessions on route.
func (t *SessionTracker) CloseRoute(route string) int {
	if t == nil || route == "" {
		return 0
	}
	t.mu.Lock()
	src := t.byRoute[route]
	list := make([]*TrackedSession, 0, len(src))
	for _, s := range src {
		list = append(list, s)
	}
	t.mu.Unlock()

	closed := 0
	for _, s := range list {
		if s.terminate() {
			closed++
		}
	}
	return closed
}

// ClosePeer immediately terminates all active sessions belonging to nodePub.
func (t *SessionTracker) ClosePeer(nodePub [penlock.PubKeySize]byte) int {
	if t == nil || nodePub == ([penlock.PubKeySize]byte{}) {
		return 0
	}
	t.mu.Lock()
	src := t.byPeer[nodePub]
	list := make([]*TrackedSession, 0, len(src))
	for _, s := range src {
		list = append(list, s)
	}
	t.mu.Unlock()

	closed := 0
	for _, s := range list {
		if s.terminate() {
			closed++
		}
	}
	return closed
}

// CloseMember immediately terminates all active sessions belonging to memberID.
func (t *SessionTracker) CloseMember(memberID string) int {
	if t == nil || memberID == "" {
		return 0
	}
	t.mu.Lock()
	src := t.byMember[memberID]
	list := make([]*TrackedSession, 0, len(src))
	for _, s := range src {
		list = append(list, s)
	}
	t.mu.Unlock()

	closed := 0
	for _, s := range list {
		if s.terminate() {
			closed++
		}
	}
	return closed
}

// CloseAll immediately terminates every tracked active session.
func (t *SessionTracker) CloseAll() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	list := make([]*TrackedSession, 0, len(t.sessions))
	for _, s := range t.sessions {
		list = append(list, s)
	}
	t.mu.Unlock()

	closed := 0
	for _, s := range list {
		if s.terminate() {
			closed++
		}
	}
	return closed
}

// Sweep evaluates isAllowed for every active tracked session that has bound a
// sub-pen scope, WireGuard peer public key, or member identifier (covering both
// locked and unlocked pens) and immediately terminates any session for which
// isAllowed returns false.
func (t *SessionTracker) Sweep(isAllowed func(route, subPen string, nodePub [penlock.PubKeySize]byte, memberID string) bool) int {
	if t == nil || isAllowed == nil {
		return 0
	}
	t.mu.Lock()
	list := make([]*TrackedSession, 0, len(t.sessions))
	for _, s := range t.sessions {
		list = append(list, s)
	}
	t.mu.Unlock()

	closed := 0
	for _, s := range list {
		s.mu.Lock()
		isDone := s.closed || s.finished
		route := s.route
		subPen := s.subPen
		nodePub := s.nodePub
		memberID := s.memberID
		s.mu.Unlock()
		if isDone {
			continue
		}
		if route == "" && subPen == "" && nodePub == ([penlock.PubKeySize]byte{}) && memberID == "" {
			continue
		}
		if !isAllowed(route, subPen, nodePub, memberID) {
			if s.terminate() {
				closed++
			}
		}
	}
	return closed
}

// SweepRevoked evaluates isAllowed for every peer public key currently holding
// an active session and immediately terminates all sessions whose peer is no
// longer permitted (revoked device, kicked/demoted member, removed authority
// key, expired attestation, or revlog gap).
func (t *SessionTracker) SweepRevoked(isAllowed func(nodePub [penlock.PubKeySize]byte) bool) int {
	if t == nil || isAllowed == nil {
		return 0
	}
	t.mu.Lock()
	peers := make([][penlock.PubKeySize]byte, 0, len(t.byPeer))
	for pub := range t.byPeer {
		peers = append(peers, pub)
	}
	t.mu.Unlock()

	closed := 0
	for _, pub := range peers {
		if !isAllowed(pub) {
			closed += t.ClosePeer(pub)
		}
	}
	return closed
}

// ActiveCount returns the current number of active tracked sessions.
func (t *SessionTracker) ActiveCount() int {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.sessions)
}

type trackedSessionCtxKey struct{}

// WithTrackedSession attaches sess to ctx so downstream handlers and dialers
// can bind peer identity and register hijacked/upstream connection closers.
func WithTrackedSession(ctx context.Context, sess *TrackedSession) context.Context {
	if sess == nil {
		return ctx
	}
	return context.WithValue(ctx, trackedSessionCtxKey{}, sess)
}

// TrackedSessionFromContext retrieves the active TrackedSession from ctx, if any.
func TrackedSessionFromContext(ctx context.Context) *TrackedSession {
	if ctx == nil {
		return nil
	}
	s, _ := ctx.Value(trackedSessionCtxKey{}).(*TrackedSession)
	return s
}

// WrapHijackTrackingWriter wraps w so that if a downstream handler (such as
// httputil.ReverseProxy handling a WebSocket upgrade) calls Hijack(), the
// hijacked net.Conn is registered with sess for immediate teardown on
// StopShare, Pen Lock revocation, or lock-pin violation.
func WrapHijackTrackingWriter(w http.ResponseWriter, sess *TrackedSession) http.ResponseWriter {
	if w == nil || sess == nil {
		return w
	}
	return &hijackTrackingResponseWriter{
		ResponseWriter: w,
		sess:           sess,
	}
}

type hijackTrackingResponseWriter struct {
	http.ResponseWriter
	sess *TrackedSession
}

func (w *hijackTrackingResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("share: %w", http.ErrNotSupported)
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, nil, err
	}
	if conn != nil && w.sess != nil {
		w.sess.AddCloser(func() { ForceCloseConn(conn) })
	}
	return conn, rw, nil
}

func (w *hijackTrackingResponseWriter) Flush() {
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (w *hijackTrackingResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func wrapSessionTrackingDialContext(base func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	if base == nil {
		return nil
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		conn, err := base(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		if sess := TrackedSessionFromContext(ctx); sess != nil && conn != nil {
			sess.AddUpstreamCloser(func() { ForceCloseConn(conn) })
		}
		return conn, nil
	}
}
