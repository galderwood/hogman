package hostd

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/galderwood/hogman/core/join/internal/fsutil"
	"github.com/galderwood/hogman/core/join/internal/portshare"
)

const (
	// IPCLockFilename is the exclusive advisory lock held by the running hostd
	// local control IPC server inside HostsBase.
	IPCLockFilename = "hostd.lock"
	// IPCSockFilename is the owner-only 0600 Unix domain socket bound inside
	// HostsBase on Unix platforms when the full path fits within sun_path bounds.
	IPCSockFilename = "hostd.sock"
	// IPCAddrFilename records the active local control IPC endpoint
	// ("unix:<path>" or "tcp:127.0.0.1:<port>") atomically with mode 0600.
	IPCAddrFilename = "hostd.addr"
	// IPCTokenFilename holds the per-startup 32-byte crypto-random hex HMAC
	// authentication secret atomically with mode 0600.
	IPCTokenFilename = "hostd.token"

	ipcUnixHost             = "hostd.local"
	ipcTokenRandomBytes     = 32
	ipcNonceHeader          = "X-Hostd-Nonce"
	ipcClientAuthHeader     = "X-Hostd-Auth"
	ipcServerAuthHeader     = "X-Hostd-Server-Auth"
	ipcNonceRandomBytes     = 16
	ipcNonceHexLen          = ipcNonceRandomBytes * 2
	ipcReqAuthDomain        = "hogman-hostd-ipc-req-v1"
	ipcRespAuthDomain       = "hogman-hostd-ipc-resp-v1"
	maxIPCNonceEntries      = 4096
	maxIPCNonceRetention    = 10 * time.Minute
	maxUnixSocketPathBytes  = 95
	maxIPCAddrFileBytes     = 256
	maxIPCTokenFileBytes    = 256
	maxIPCRequestBodyBytes  = 64 << 10 // 64 KiB
	maxIPCResponseBodyBytes = 4 << 20  // 4 MiB
	defaultIPCDialTimeout   = 2 * time.Second
	defaultIPCAvailTimeout  = 1 * time.Second
	ipcShutdownTimeout      = 2 * time.Second
)

// Sentinel errors returned by local control IPC operations.
var (
	ErrIPCUnavailable    = errors.New("hostd: local control IPC unavailable")
	ErrIPCAlreadyStarted = errors.New("hostd: local control IPC already started")
	ErrIPCUnauthorized   = errors.New("hostd: local control IPC unauthorized")
)

// IPCError captures a non-2xx HTTP response returned by the hostd local
// control IPC server while preserving sentinel error matching via errors.Is.
type IPCError struct {
	Status int
	Code   string
	Msg    string
}

func (e *IPCError) Error() string {
	if e == nil {
		return ""
	}
	return e.Msg
}

// Unwrap maps structured IPC error codes back to hostd sentinel errors so CLI
// callers can inspect IPC failures with errors.Is just like in-process calls.
func (e *IPCError) Unwrap() error {
	if e == nil {
		return nil
	}
	switch e.Code {
	case "unauthorized":
		return ErrIPCUnauthorized
	case "invalid_zone":
		return ErrInvalidZone
	case "invalid_share_fqdn":
		return ErrInvalidShareFQDN
	case "invalid_share_spec":
		return ErrInvalidShareSpec
	case "pen_not_found":
		return ErrPenNotFound
	case "share_not_found":
		return ErrShareNotFound
	case "share_already_exists":
		return ErrShareAlreadyExists
	case "invalid_port_share_spec":
		return ErrInvalidPortShareSpec
	case "port_share_not_found":
		return ErrPortShareNotFound
	case "port_share_already_exists":
		return ErrPortShareAlreadyExists
	case "port_confirmation_required":
		return portshare.ErrPortConfirmationRequired
	case "cannot_stop_console_route":
		return ErrCannotStopConsoleRoute
	case "daemon_not_started":
		return ErrDaemonNotStarted
	case "daemon_closed":
		return ErrDaemonClosed
	default:
		if e.Status == http.StatusUnauthorized {
			return ErrIPCUnauthorized
		}
		return nil
	}
}

// IPCAddShareRequest is the JSON request payload for POST /hostd/shares.
type IPCAddShareRequest struct {
	Zone string    `json:"zone"`
	Spec ShareSpec `json:"spec"`
}

// IPCStopShareRequest is the JSON request payload for POST /hostd/shares/stop.
type IPCStopShareRequest struct {
	Zone string `json:"zone"`
	FQDN string `json:"fqdn"`
}

// IPCEnsurePortShareRequest is the JSON request payload for POST /hostd/port-shares.
type IPCEnsurePortShareRequest struct {
	Zone    string           `json:"zone"`
	Request PortShareRequest `json:"request"`
}

// IPCStopPortShareRequest is the JSON request payload for POST /hostd/port-shares/stop.
type IPCStopPortShareRequest struct {
	Zone   string `json:"zone"`
	SubPen string `json:"subpen,omitempty"`
	Name   string `json:"name,omitempty"`
	ID     int64  `json:"id,omitempty"`
}

type ipcPortSharesListResponse struct {
	PortShares []PortShareStatus `json:"port_shares"`
}

type ipcOKResponse struct {
	OK bool `json:"ok"`
}

type ipcErrorResponse struct {
	Error string `json:"error"`
	Code  string `json:"code,omitempty"`
}

type ipcServer struct {
	daemon       *Daemon
	hostsBase    string
	addrFile     string
	tokenFile    string
	sockPath     string
	addrLine     string
	expectedHost string

	ln        net.Listener
	httpSrv   *http.Server
	serveDone chan struct{}
	unlock    func()

	tokenMu sync.RWMutex
	token   []byte

	nonceMu    sync.Mutex
	seenNonces map[string]time.Time

	stopSrvOnce sync.Once
	unlockOnce  sync.Once
	stopErr     error
}

// StartIPC starts the owner-only local control IPC server under d.hostsBase.
// It acquires an exclusive non-blocking lock on hostd.lock, removes any stale
// hostd.addr/hostd.token files, binds an owner-only 0600 Unix domain socket
// (falling back to 127.0.0.1:0 on Windows or when the Unix socket path exceeds
// the OS sun_path limit), writes a fresh 32-byte crypto-random HMAC secret to
// 0600 hostd.token, and publishes the endpoint to 0600 hostd.addr. Daemon.Close
// shuts down the IPC server and cleans up all IPC files automatically.
func (d *Daemon) StartIPC() error {
	if d == nil {
		return ErrDaemonClosed
	}
	d.opMu.Lock()
	defer d.opMu.Unlock()

	d.mu.RLock()
	if d.closed {
		d.mu.RUnlock()
		return ErrDaemonClosed
	}
	if d.ipc != nil {
		d.mu.RUnlock()
		return ErrIPCAlreadyStarted
	}
	d.mu.RUnlock()

	srv, err := startIPCServer(d)
	if err != nil {
		return err
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		_ = srv.closeServer()
		srv.releaseLock()
		return ErrDaemonClosed
	}
	if d.ipc != nil {
		d.mu.Unlock()
		_ = srv.closeServer()
		srv.releaseLock()
		return ErrIPCAlreadyStarted
	}
	d.ipc = srv
	d.mu.Unlock()
	return nil
}

// CloseIPC stops the local control IPC server, removes hostd.addr, hostd.token,
// and hostd.sock, zeroes the in-memory bearer token, and releases hostd.lock.
// It is idempotent and also invoked automatically by Daemon.Close.
func (d *Daemon) CloseIPC() error {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	ipc := d.ipc
	d.ipc = nil
	d.mu.Unlock()
	if ipc == nil {
		return nil
	}
	err := ipc.closeServer()
	ipc.releaseLock()
	return err
}

// IPCAddr returns the active local control IPC endpoint string ("unix:<path>"
// or "tcp:127.0.0.1:<port>"), or "" when the IPC server is not running.
func (d *Daemon) IPCAddr() string {
	if d == nil {
		return ""
	}
	d.mu.RLock()
	ipc := d.ipc
	d.mu.RUnlock()
	if ipc == nil {
		return ""
	}
	return ipc.addrLine
}

func startIPCServer(d *Daemon) (*ipcServer, error) {
	if strings.TrimSpace(d.hostsBase) == "" {
		return nil, errors.New("hostd: hosts base directory is required for IPC")
	}
	cleanBase := filepath.Clean(d.hostsBase)
	if err := storeCheckNotSymlinkIfExists(cleanBase, true); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cleanBase, 0o700); err != nil {
		return nil, err
	}
	if err := fsutil.RestrictOwnerOnly(cleanBase); err != nil {
		return nil, err
	}

	addrFile := filepath.Join(cleanBase, IPCAddrFilename)
	tokenFile := filepath.Join(cleanBase, IPCTokenFilename)
	lockFile := filepath.Join(cleanBase, IPCLockFilename)
	if err := storeCheckNotSymlinkIfExists(addrFile, false); err != nil {
		return nil, err
	}
	if err := storeCheckNotSymlinkIfExists(tokenFile, false); err != nil {
		return nil, err
	}
	if err := storeCheckNotSymlinkIfExists(lockFile, false); err != nil {
		return nil, err
	}

	unlock, err := fsutil.AcquireFileLock(cleanBase, IPCLockFilename)
	if err != nil {
		return nil, fmt.Errorf("hostd: acquire IPC lock: %w", err)
	}

	// Now that we hold the exclusive hostd.lock, remove any stale addr/token
	// files left by an unclean shutdown before binding and writing fresh state.
	if err := storeCheckNotSymlinkIfExists(addrFile, false); err != nil {
		unlock()
		return nil, err
	}
	if err := storeCheckNotSymlinkIfExists(tokenFile, false); err != nil {
		unlock()
		return nil, err
	}
	_ = os.Remove(addrFile)
	_ = os.Remove(tokenFile)

	var (
		ln           net.Listener
		sockPath     string
		addrLine     string
		expectedHost string
	)
	cleanupOnErr := func() {
		if ln != nil {
			_ = ln.Close()
		}
		_ = os.Remove(addrFile)
		_ = os.Remove(tokenFile)
		if sockPath != "" && verifyUnixSocketPath(sockPath) == nil {
			_ = os.Remove(sockPath)
		}
		unlock()
	}

	cand := filepath.Join(cleanBase, IPCSockFilename)
	if runtime.GOOS != "windows" && len(cand) <= maxUnixSocketPathBytes {
		ln, err = listenUnixPrivate(cand)
		if err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("hostd: bind Unix IPC socket %s: %w", cand, err)
		}
		sockPath = cand
		addrLine = "unix:" + cand
		expectedHost = ipcUnixHost
	} else {
		ln, err = net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			cleanupOnErr()
			return nil, fmt.Errorf("hostd: bind loopback IPC listener: %w", err)
		}
		tcpAddr := ln.Addr().String()
		addrLine = "tcp:" + tcpAddr
		expectedHost = tcpAddr
	}

	var rawTok [ipcTokenRandomBytes]byte
	if _, err := rand.Read(rawTok[:]); err != nil {
		clear(rawTok[:])
		cleanupOnErr()
		return nil, fmt.Errorf("hostd: generate IPC token: %w", err)
	}
	tokBytes := make([]byte, hex.EncodedLen(len(rawTok)))
	hex.Encode(tokBytes, rawTok[:])
	clear(rawTok[:])

	tokFileBytes := make([]byte, len(tokBytes)+1)
	copy(tokFileBytes, tokBytes)
	tokFileBytes[len(tokBytes)] = '\n'
	err = fsutil.WriteFileAtomic(tokenFile, tokFileBytes, 0o600)
	clear(tokFileBytes)
	if err != nil {
		clear(tokBytes)
		cleanupOnErr()
		return nil, fmt.Errorf("hostd: write %s: %w", IPCTokenFilename, err)
	}

	s := &ipcServer{
		daemon:       d,
		hostsBase:    cleanBase,
		addrFile:     addrFile,
		tokenFile:    tokenFile,
		sockPath:     sockPath,
		addrLine:     addrLine,
		expectedHost: expectedHost,
		ln:           ln,
		serveDone:    make(chan struct{}),
		unlock:       unlock,
		token:        tokBytes,
		seenNonces:   make(map[string]time.Time),
	}
	s.httpSrv = &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
	}

	go func() {
		defer close(s.serveDone)
		if serr := s.httpSrv.Serve(ln); serr != nil && !errors.Is(serr, http.ErrServerClosed) && !errors.Is(serr, net.ErrClosed) {
			d.logger.Warn("hostd: local IPC listener stopped", "err", serr)
		}
	}()

	// Publish hostd.addr AFTER hostd.token is on disk and the accept loop is
	// running so clients discovering hostd.addr never observe a half-ready server.
	if err := fsutil.WriteFileAtomic(addrFile, []byte(addrLine+"\n"), 0o600); err != nil {
		_ = s.closeServer()
		s.releaseLock()
		return nil, fmt.Errorf("hostd: write %s: %w", IPCAddrFilename, err)
	}

	return s, nil
}

func isValidIPCNonce(nonce string) bool {
	if len(nonce) != ipcNonceHexLen {
		return false
	}
	for i := 0; i < len(nonce); i++ {
		c := nonce[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

func computeIPCRequestMAC(token []byte, method, path, nonce string, body []byte) []byte {
	bodySum := sha256.Sum256(body)
	mac := hmac.New(sha256.New, token)
	_, _ = mac.Write([]byte(ipcReqAuthDomain))
	_, _ = mac.Write([]byte("\n"))
	_, _ = mac.Write([]byte(method))
	_, _ = mac.Write([]byte("\n"))
	_, _ = mac.Write([]byte(path))
	_, _ = mac.Write([]byte("\n"))
	_, _ = mac.Write([]byte(nonce))
	_, _ = mac.Write([]byte("\n"))
	_, _ = mac.Write([]byte(hex.EncodeToString(bodySum[:])))
	return mac.Sum(nil)
}

func computeIPCResponseMAC(token []byte, status int, nonce string, body []byte) []byte {
	bodySum := sha256.Sum256(body)
	mac := hmac.New(sha256.New, token)
	_, _ = mac.Write([]byte(ipcRespAuthDomain))
	_, _ = mac.Write([]byte("\n"))
	_, _ = mac.Write([]byte(strconv.Itoa(status)))
	_, _ = mac.Write([]byte("\n"))
	_, _ = mac.Write([]byte(nonce))
	_, _ = mac.Write([]byte("\n"))
	_, _ = mac.Write([]byte(hex.EncodeToString(bodySum[:])))
	return mac.Sum(nil)
}

func (s *ipcServer) verifyRequestMAC(method, path, nonce string, body []byte, gotAuthHex string) bool {
	if len(gotAuthHex) != sha256.Size*2 {
		return false
	}
	gotMAC, err := hex.DecodeString(gotAuthHex)
	if err != nil || len(gotMAC) != sha256.Size {
		return false
	}
	s.tokenMu.RLock()
	defer s.tokenMu.RUnlock()
	if len(s.token) == 0 {
		return false
	}
	wantMAC := computeIPCRequestMAC(s.token, method, path, nonce, body)
	return hmac.Equal(gotMAC, wantMAC)
}

func (s *ipcServer) claimNonce(nonce string) bool {
	now := time.Now()
	s.nonceMu.Lock()
	defer s.nonceMu.Unlock()
	if s.seenNonces == nil {
		s.seenNonces = make(map[string]time.Time)
	}
	if _, exists := s.seenNonces[nonce]; exists {
		return false
	}
	if len(s.seenNonces) >= maxIPCNonceEntries {
		for k, ts := range s.seenNonces {
			if now.Sub(ts) > maxIPCNonceRetention {
				delete(s.seenNonces, k)
			}
		}
		if len(s.seenNonces) >= maxIPCNonceEntries {
			clear(s.seenNonces)
		}
	}
	s.seenNonces[nonce] = now
	return true
}

func (s *ipcServer) signResponse(status int, nonce string, body []byte) (string, bool) {
	s.tokenMu.RLock()
	defer s.tokenMu.RUnlock()
	if len(s.token) == 0 {
		return "", false
	}
	return hex.EncodeToString(computeIPCResponseMAC(s.token, status, nonce, body)), true
}

func (s *ipcServer) zeroToken() {
	s.tokenMu.Lock()
	clear(s.token)
	s.token = nil
	s.tokenMu.Unlock()
}

func (s *ipcServer) closeServer() error {
	if s == nil {
		return nil
	}
	s.stopSrvOnce.Do(func() {
		// Remove endpoint and token files first so new local clients stop
		// attempting connections immediately while in-flight requests drain.
		if s.addrFile != "" {
			_ = os.Remove(s.addrFile)
		}
		if s.tokenFile != "" {
			_ = os.Remove(s.tokenFile)
		}
		if s.httpSrv != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), ipcShutdownTimeout)
			err := s.httpSrv.Shutdown(shutCtx)
			cancel()
			if err != nil {
				_ = s.httpSrv.Close()
				if !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
					s.stopErr = err
				}
			}
		} else if s.ln != nil {
			_ = s.ln.Close()
		}
		if s.serveDone != nil {
			<-s.serveDone
		}
		if s.sockPath != "" && verifyUnixSocketPath(s.sockPath) == nil {
			_ = os.Remove(s.sockPath)
		}
		s.zeroToken()
	})
	return s.stopErr
}

func (s *ipcServer) releaseLock() {
	if s == nil {
		return
	}
	s.unlockOnce.Do(func() {
		if s.unlock != nil {
			s.unlock()
		}
	})
}

// ServeHTTP handles authenticated local control IPC requests.
func (s *ipcServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Cache-Control", "no-store")

	// Reject browser/CSRF/Fetch Metadata probes unconditionally so no web page
	// can ever interact with the local loopback control port.
	if hasBrowserHeaders(r) {
		writeIPCError(w, http.StatusForbidden, "forbidden", "browser requests forbidden")
		return
	}

	// Reject proxy-form absolute URIs, query strings, and mismatched Host headers (DNS rebinding defense).
	if r.URL.IsAbs() || r.URL.RawQuery != "" || r.Host != s.expectedHost {
		writeIPCError(w, http.StatusForbidden, "forbidden", "invalid host header")
		return
	}

	// Authenticate every request via mutual nonce-bound HMAC-SHA256 before routing;
	// raw secret tokens are never accepted or transmitted on the wire.
	nonceVals := r.Header.Values(ipcNonceHeader)
	authVals := r.Header.Values(ipcClientAuthHeader)
	if len(nonceVals) != 1 || len(authVals) != 1 || !isValidIPCNonce(nonceVals[0]) {
		writeIPCError(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}
	nonce := nonceVals[0]
	gotAuth := authVals[0]

	r.Body = http.MaxBytesReader(w, r.Body, maxIPCRequestBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeIPCError(w, http.StatusRequestEntityTooLarge, "body_too_large", "request body too large")
			return
		}
		writeIPCError(w, http.StatusBadRequest, "invalid_body", "failed to read request body")
		return
	}
	defer clear(rawBody)

	if !s.verifyRequestMAC(r.Method, r.URL.Path, nonce, rawBody, gotAuth) || !s.claimNonce(nonce) {
		writeIPCError(w, http.StatusUnauthorized, "unauthorized", "unauthorized")
		return
	}

	switch r.URL.Path {
	case "/hostd/status":
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			s.writeSignedIPCError(w, nonce, http.StatusMethodNotAllowed, "method_not_allowed", "GET required")
			return
		}
		s.writeSignedIPCJSON(w, nonce, http.StatusOK, s.daemon.Status())

	case "/hostd/shares":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			s.writeSignedIPCError(w, nonce, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
			return
		}
		var req IPCAddShareRequest
		if !s.decodeIPCJSONBody(w, nonce, rawBody, &req) {
			return
		}
		if strings.TrimSpace(req.Zone) == "" {
			s.writeSignedIPCError(w, nonce, http.StatusBadRequest, "invalid_zone", "zone is required")
			return
		}
		res, err := s.daemon.AddShare(r.Context(), req.Zone, req.Spec)
		if err != nil {
			s.writeSignedIPCDaemonError(w, nonce, err)
			return
		}
		s.writeSignedIPCJSON(w, nonce, http.StatusOK, res)

	case "/hostd/shares/stop":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			s.writeSignedIPCError(w, nonce, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
			return
		}
		var req IPCStopShareRequest
		if !s.decodeIPCJSONBody(w, nonce, rawBody, &req) {
			return
		}
		if strings.TrimSpace(req.Zone) == "" {
			s.writeSignedIPCError(w, nonce, http.StatusBadRequest, "invalid_zone", "zone is required")
			return
		}
		if strings.TrimSpace(req.FQDN) == "" {
			s.writeSignedIPCError(w, nonce, http.StatusBadRequest, "share_not_found", "fqdn is required")
			return
		}
		if err := s.daemon.StopShare(r.Context(), req.Zone, req.FQDN); err != nil {
			s.writeSignedIPCDaemonError(w, nonce, err)
			return
		}
		s.writeSignedIPCJSON(w, nonce, http.StatusOK, ipcOKResponse{OK: true})

	case "/hostd/port-shares":
		switch r.Method {
		case http.MethodGet:
			s.writeSignedIPCJSON(w, nonce, http.StatusOK, ipcPortSharesListResponse{
				PortShares: s.daemon.ListPortShares(""),
			})
		case http.MethodPost:
			var req IPCEnsurePortShareRequest
			if !s.decodeIPCJSONBody(w, nonce, rawBody, &req) {
				return
			}
			if strings.TrimSpace(req.Zone) == "" {
				s.writeSignedIPCError(w, nonce, http.StatusBadRequest, "invalid_zone", "zone is required")
				return
			}
			res, err := s.daemon.EnsurePortShare(r.Context(), req.Zone, req.Request)
			if err != nil {
				s.writeSignedIPCDaemonError(w, nonce, err)
				return
			}
			s.writeSignedIPCJSON(w, nonce, http.StatusOK, res)
		default:
			w.Header().Set("Allow", "GET, POST")
			s.writeSignedIPCError(w, nonce, http.StatusMethodNotAllowed, "method_not_allowed", "GET or POST required")
		}

	case "/hostd/port-shares/stop":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			s.writeSignedIPCError(w, nonce, http.StatusMethodNotAllowed, "method_not_allowed", "POST required")
			return
		}
		var req IPCStopPortShareRequest
		if !s.decodeIPCJSONBody(w, nonce, rawBody, &req) {
			return
		}
		if strings.TrimSpace(req.Zone) == "" {
			s.writeSignedIPCError(w, nonce, http.StatusBadRequest, "invalid_zone", "zone is required")
			return
		}
		if err := s.daemon.StopPortShare(r.Context(), req.Zone, req.SubPen, req.Name, req.ID); err != nil {
			s.writeSignedIPCDaemonError(w, nonce, err)
			return
		}
		s.writeSignedIPCJSON(w, nonce, http.StatusOK, ipcOKResponse{OK: true})

	default:
		s.writeSignedIPCError(w, nonce, http.StatusNotFound, "not_found", "not found")
	}
}

func hasBrowserHeaders(r *http.Request) bool {
	return strings.TrimSpace(r.Header.Get("Origin")) != "" ||
		strings.TrimSpace(r.Header.Get("Referer")) != "" ||
		strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")) != "" ||
		strings.TrimSpace(r.Header.Get("Sec-Fetch-Mode")) != "" ||
		strings.TrimSpace(r.Header.Get("Sec-Fetch-Dest")) != ""
}

func (s *ipcServer) decodeIPCJSONBody(w http.ResponseWriter, nonce string, raw []byte, dst any) bool {
	if len(bytes.TrimSpace(raw)) == 0 {
		s.writeSignedIPCError(w, nonce, http.StatusBadRequest, "empty_body", "request body is required")
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		s.writeSignedIPCError(w, nonce, http.StatusBadRequest, "invalid_json", "invalid JSON request")
		return false
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		s.writeSignedIPCError(w, nonce, http.StatusBadRequest, "trailing_json", "trailing JSON data rejected")
		return false
	}
	return true
}

func (s *ipcServer) writeSignedIPCJSON(w http.ResponseWriter, nonce string, status int, v any) {
	body, err := json.Marshal(v)
	if err != nil {
		status = http.StatusInternalServerError
		body = []byte(`{"error":"failed to encode response","code":"internal_error"}`)
	}
	body = append(body, '\n')
	if sig, ok := s.signResponse(status, nonce, body); ok {
		w.Header().Set(ipcServerAuthHeader, sig)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (s *ipcServer) writeSignedIPCError(w http.ResponseWriter, nonce string, status int, code, msg string) {
	s.writeSignedIPCJSON(w, nonce, status, ipcErrorResponse{Error: msg, Code: code})
}

func (s *ipcServer) writeSignedIPCDaemonError(w http.ResponseWriter, nonce string, err error) {
	status, code := mapDaemonErrorToIPC(err)
	s.writeSignedIPCError(w, nonce, status, code, err.Error())
}

func writeIPCJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeIPCError(w http.ResponseWriter, status int, code, msg string) {
	writeIPCJSON(w, status, ipcErrorResponse{Error: msg, Code: code})
}

func mapDaemonErrorToIPC(err error) (int, string) {
	switch {
	case errors.Is(err, ErrInvalidZone):
		return http.StatusBadRequest, "invalid_zone"
	case errors.Is(err, ErrInvalidShareFQDN):
		return http.StatusBadRequest, "invalid_share_fqdn"
	case errors.Is(err, ErrInvalidShareSpec):
		return http.StatusBadRequest, "invalid_share_spec"
	case errors.Is(err, ErrPenNotFound):
		return http.StatusNotFound, "pen_not_found"
	case errors.Is(err, ErrShareNotFound):
		return http.StatusNotFound, "share_not_found"
	case errors.Is(err, ErrShareAlreadyExists):
		return http.StatusConflict, "share_already_exists"
	case errors.Is(err, portshare.ErrPortConfirmationRequired):
		return http.StatusConflict, "port_confirmation_required"
	case errors.Is(err, ErrInvalidPortShareSpec):
		return http.StatusBadRequest, "invalid_port_share_spec"
	case errors.Is(err, ErrPortShareNotFound):
		return http.StatusNotFound, "port_share_not_found"
	case errors.Is(err, ErrPortShareAlreadyExists):
		return http.StatusConflict, "port_share_already_exists"
	case errors.Is(err, ErrCannotStopConsoleRoute):
		return http.StatusForbidden, "cannot_stop_console_route"
	case errors.Is(err, ErrDaemonNotStarted):
		return http.StatusServiceUnavailable, "daemon_not_started"
	case errors.Is(err, ErrDaemonClosed):
		return http.StatusServiceUnavailable, "daemon_closed"
	default:
		return http.StatusInternalServerError, "internal_error"
	}
}

// ---------------------------------------------------------------------------
// Local control IPC client
// ---------------------------------------------------------------------------

// IPCClient talks to a running hostd daemon over its owner-only local control
// IPC endpoint (<hostsBase>/hostd.addr + <hostsBase>/hostd.token).
type IPCClient struct {
	hostsBase   string
	dialTimeout time.Duration
}

// NewIPCClient returns an IPCClient targeting the hostd daemon in hostsBase.
func NewIPCClient(hostsBase string) *IPCClient {
	return &IPCClient{
		hostsBase:   strings.TrimSpace(hostsBase),
		dialTimeout: defaultIPCDialTimeout,
	}
}

// IPCStatus queries GET /hostd/status from the running hostd daemon in hostsBase.
func IPCStatus(ctx context.Context, hostsBase string) (DaemonStatus, error) {
	return NewIPCClient(hostsBase).Status(ctx)
}

// IPCAddShare invokes POST /hostd/shares on the running hostd daemon in hostsBase.
func IPCAddShare(ctx context.Context, hostsBase, zone string, spec ShareSpec) (*ShareAddResult, error) {
	return NewIPCClient(hostsBase).AddShare(ctx, zone, spec)
}

// IPCStopShare invokes POST /hostd/shares/stop on the running hostd daemon in hostsBase.
func IPCStopShare(ctx context.Context, hostsBase, zone, fqdn string) error {
	return NewIPCClient(hostsBase).StopShare(ctx, zone, fqdn)
}

// IPCEnsurePortShare invokes POST /hostd/port-shares on the running hostd daemon.
func IPCEnsurePortShare(ctx context.Context, hostsBase, zone string, req PortShareRequest) (*PortShareEnsureResult, error) {
	return NewIPCClient(hostsBase).EnsurePortShare(ctx, zone, req)
}

// IPCStopPortShare invokes POST /hostd/port-shares/stop on the running hostd daemon.
func IPCStopPortShare(ctx context.Context, hostsBase, zone, subPen, name string, id int64) error {
	return NewIPCClient(hostsBase).StopPortShare(ctx, zone, subPen, name, id)
}

// IPCListPortShares invokes GET /hostd/port-shares on the running hostd daemon.
func IPCListPortShares(ctx context.Context, hostsBase string) ([]PortShareStatus, error) {
	return NewIPCClient(hostsBase).ListPortShares(ctx)
}

// IPCAvailable reports whether a live hostd daemon in hostsBase is accepting
// authenticated local control IPC requests.
func IPCAvailable(hostsBase string) bool {
	return NewIPCClient(hostsBase).Available()
}

// Available probes the local control IPC endpoint with a short timeout to verify
// a live hostd daemon is responding and accepts hostd.token.
func (c *IPCClient) Available() bool {
	if c == nil || c.hostsBase == "" {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), defaultIPCAvailTimeout)
	defer cancel()
	_, err := c.Status(ctx)
	return err == nil
}

// Status fetches the current DaemonStatus snapshot from the running hostd daemon.
func (c *IPCClient) Status(ctx context.Context) (DaemonStatus, error) {
	var out DaemonStatus
	if err := c.doJSON(ctx, http.MethodGet, "/hostd/status", nil, &out); err != nil {
		return DaemonStatus{}, err
	}
	return out, nil
}

// AddShare registers and mounts a share on the running hostd daemon.
func (c *IPCClient) AddShare(ctx context.Context, zone string, spec ShareSpec) (*ShareAddResult, error) {
	var out ShareAddResult
	req := IPCAddShareRequest{Zone: zone, Spec: spec}
	if err := c.doJSON(ctx, http.MethodPost, "/hostd/shares", req, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// StopShare removes a share route from the running hostd daemon.
func (c *IPCClient) StopShare(ctx context.Context, zone, fqdn string) error {
	req := IPCStopShareRequest{Zone: zone, FQDN: fqdn}
	return c.doJSON(ctx, http.MethodPost, "/hostd/shares/stop", req, nil)
}

// EnsurePortShare registers or updates a scoped TCP/UDP port share on hostd.
func (c *IPCClient) EnsurePortShare(ctx context.Context, zone string, req PortShareRequest) (*PortShareEnsureResult, error) {
	var out PortShareEnsureResult
	if err := c.doJSON(ctx, http.MethodPost, "/hostd/port-shares", IPCEnsurePortShareRequest{
		Zone:    zone,
		Request: req,
	}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// StopPortShare removes a scoped TCP/UDP port share from hostd.
func (c *IPCClient) StopPortShare(ctx context.Context, zone, subPen, name string, id int64) error {
	return c.doJSON(ctx, http.MethodPost, "/hostd/port-shares/stop", IPCStopPortShareRequest{
		Zone:   zone,
		SubPen: subPen,
		Name:   name,
		ID:     id,
	}, nil)
}

// ListPortShares fetches configured port shares from the running hostd daemon.
func (c *IPCClient) ListPortShares(ctx context.Context) ([]PortShareStatus, error) {
	var out ipcPortSharesListResponse
	if err := c.doJSON(ctx, http.MethodGet, "/hostd/port-shares", nil, &out); err != nil {
		return nil, err
	}
	if out.PortShares == nil {
		return []PortShareStatus{}, nil
	}
	return out.PortShares, nil
}

func (c *IPCClient) doJSON(ctx context.Context, method, path string, in, out any) error {
	if c == nil || strings.TrimSpace(c.hostsBase) == "" {
		return fmt.Errorf("%w: hosts base directory is required", ErrIPCUnavailable)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	cleanBase := filepath.Clean(c.hostsBase)
	if err := storeCheckDirStrict(cleanBase); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %v", ErrIPCUnavailable, err)
		}
		return err
	}

	addrBytes, err := storeReadRegularFile(filepath.Join(cleanBase, IPCAddrFilename), maxIPCAddrFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %v", ErrIPCUnavailable, err)
		}
		return err
	}
	tokenBytes, err := storeReadRegularFile(filepath.Join(cleanBase, IPCTokenFilename), maxIPCTokenFileBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: %v", ErrIPCUnavailable, err)
		}
		return err
	}
	defer clear(tokenBytes)

	tokBytes := bytes.TrimSpace(tokenBytes)
	if len(tokBytes) == 0 {
		return fmt.Errorf("hostd: %s is empty", IPCTokenFilename)
	}

	dialTimeout := c.dialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultIPCDialTimeout
	}

	endpoint := strings.TrimSpace(string(addrBytes))
	var (
		tr     *http.Transport
		reqURL string
	)
	switch {
	case strings.HasPrefix(endpoint, "unix:"):
		sockPath := strings.TrimSpace(strings.TrimPrefix(endpoint, "unix:"))
		if sockPath == "" || !filepath.IsAbs(sockPath) {
			return fmt.Errorf("hostd: invalid unix IPC socket path in %s", IPCAddrFilename)
		}
		if err := verifyUnixSocketPath(sockPath); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("%w: %v", ErrIPCUnavailable, err)
			}
			return err
		}
		tr = &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			DialContext: func(dctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: dialTimeout}).DialContext(dctx, "unix", sockPath)
			},
		}
		reqURL = "http://" + ipcUnixHost + path

	case strings.HasPrefix(endpoint, "tcp:"):
		tcpAddr := strings.TrimSpace(strings.TrimPrefix(endpoint, "tcp:"))
		host, portStr, serr := net.SplitHostPort(tcpAddr)
		if serr != nil || (host != "127.0.0.1" && host != "::1") {
			return fmt.Errorf("hostd: refusing non-loopback IPC address %q", tcpAddr)
		}
		portNum, perr := strconv.Atoi(portStr)
		if perr != nil || portNum < 1 || portNum > 65535 {
			return fmt.Errorf("hostd: invalid loopback IPC port in %q", tcpAddr)
		}
		tr = &http.Transport{
			Proxy:             nil,
			DisableKeepAlives: true,
			DialContext:       (&net.Dialer{Timeout: dialTimeout}).DialContext,
		}
		reqURL = "http://" + tcpAddr + path

	default:
		return fmt.Errorf("hostd: invalid local control IPC endpoint in %s", IPCAddrFilename)
	}
	defer tr.CloseIdleConnections()

	var (
		reqBody    []byte
		bodyReader io.Reader
	)
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		defer clear(raw)
		reqBody = raw
		bodyReader = bytes.NewReader(raw)
	}

	var rawNonce [ipcNonceRandomBytes]byte
	if _, err := rand.Read(rawNonce[:]); err != nil {
		return fmt.Errorf("hostd: generate IPC nonce: %w", err)
	}
	nonce := hex.EncodeToString(rawNonce[:])
	reqMAC := computeIPCRequestMAC(tokBytes, method, path, nonce, reqBody)

	req, err := http.NewRequestWithContext(ctx, method, reqURL, bodyReader)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set(ipcNonceHeader, nonce)
	req.Header.Set(ipcClientAuthHeader, hex.EncodeToString(reqMAC))

	hc := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("%w: %v", ErrIPCUnavailable, err)
	}
	defer resp.Body.Close()

	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, maxIPCResponseBodyBytes+1))
	if err != nil {
		return fmt.Errorf("hostd: read IPC response: %w", err)
	}
	if len(rawResp) > maxIPCResponseBodyBytes {
		return errors.New("hostd: IPC response exceeded maximum allowed size")
	}

	// Verify server HMAC-SHA256 in constant time BEFORE inspecting status or
	// parsing/trusting any response body so a rogue local TCP listener can never
	// spoof IPC responses.
	srvAuthVals := resp.Header.Values(ipcServerAuthHeader)
	if len(srvAuthVals) != 1 || len(srvAuthVals[0]) != sha256.Size*2 {
		return fmt.Errorf("%w: missing or malformed server authentication header", ErrIPCUnauthorized)
	}
	gotSrvMAC, decErr := hex.DecodeString(srvAuthVals[0])
	if decErr != nil || len(gotSrvMAC) != sha256.Size {
		return fmt.Errorf("%w: invalid server authentication header", ErrIPCUnauthorized)
	}
	wantSrvMAC := computeIPCResponseMAC(tokBytes, resp.StatusCode, nonce, rawResp)
	if !hmac.Equal(gotSrvMAC, wantSrvMAC) {
		return fmt.Errorf("%w: server authentication mismatch", ErrIPCUnauthorized)
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		var errBody ipcErrorResponse
		if json.Unmarshal(rawResp, &errBody) == nil && errBody.Error != "" {
			return &IPCError{
				Status: resp.StatusCode,
				Code:   strings.TrimSpace(errBody.Code),
				Msg:    errBody.Error,
			}
		}
		msg := strings.TrimSpace(string(rawResp))
		if msg == "" {
			msg = http.StatusText(resp.StatusCode)
		}
		return &IPCError{
			Status: resp.StatusCode,
			Msg:    msg,
		}
	}

	if out != nil && len(bytes.TrimSpace(rawResp)) > 0 {
		if err := json.Unmarshal(rawResp, out); err != nil {
			return fmt.Errorf("hostd: decode IPC response: %w", err)
		}
	}
	return nil
}
