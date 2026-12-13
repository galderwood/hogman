package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type connIDContextKey struct{}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func testCertPEM(srv *httptest.Server) string {
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: srv.Certificate().Raw,
	}))
}

func TestDownloadRetryOnSlowAttemptUsesFreshTCPConnection(t *testing.T) {
	t.Parallel()

	payload := bytes.Repeat([]byte("hogman-binary-payload-"), 12000) // ~264 KiB
	wantHex := sha256Hex(payload)

	var (
		attempts     atomic.Int32
		nextConnID   atomic.Int64
		mu           sync.Mutex
		remotePorts  []string
		connIDs      []int64
		attempt1HTTP int
	)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		_, port, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			t.Errorf("SplitHostPort(%q): %v", r.RemoteAddr, err)
		}
		cid, _ := r.Context().Value(connIDContextKey{}).(int64)
		mu.Lock()
		remotePorts = append(remotePorts, port)
		connIDs = append(connIDs, cid)
		if n == 1 {
			attempt1HTTP = r.ProtoMajor
		}
		mu.Unlock()

		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)

		if n == 1 {
			// Trickle well below the configured 1 MiB/s low-speed limit (~16 KiB/s).
			const chunkSize = 512
			for off := 0; off < len(payload); off += chunkSize {
				end := off + chunkSize
				if end > len(payload) {
					end = len(payload)
				}
				if _, err := w.Write(payload[off:end]); err != nil {
					return
				}
				if flusher != nil {
					flusher.Flush()
				}
				timer := time.NewTimer(30 * time.Millisecond)
				select {
				case <-r.Context().Done():
					timer.Stop()
					return
				case <-timer.C:
				}
			}
			return
		}

		// Attempt 2 serves immediately at full speed.
		_, _ = w.Write(payload)
	}))
	srv.EnableHTTP2 = true
	srv.Config.ConnContext = func(ctx context.Context, _ net.Conn) context.Context {
		return context.WithValue(ctx, connIDContextKey{}, nextConnID.Add(1))
	}
	srv.StartTLS()
	defer srv.Close()

	// Use HTTPClient with the test server's custom CA so we also verify that
	// cloning http.Transport on retry preserves TLSClientConfig and CheckRedirect.
	host := strings.TrimPrefix(srv.URL, "https://")
	client, err := HTTPClient("", testCertPEM(srv), host, 15*time.Second)
	if err != nil {
		t.Fatalf("HTTPClient: %v", err)
	}

	tmpDir := t.TempDir()
	var retryEvents []string
	start := time.Now()
	gotPath, err := downloadVerifiedBinary(client, srv.URL+"/hogman", "hogman", wantHex, tmpDir, downloadOptions{
		MaxAttempts:              3,
		LowSpeedWindow:           150 * time.Millisecond,
		LowSpeedLimitBytesPerSec: 1 << 20, // 1 MiB/s
		FinalAttemptStallTimeout: 2 * time.Second,
		WatchdogTick:             15 * time.Millisecond,
		OnRetry: func(nextAttempt, maxAttempts int, reason string) {
			retryEvents = append(retryEvents, strconv.Itoa(nextAttempt)+"/"+strconv.Itoa(maxAttempts)+":"+reason)
		},
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("downloadVerifiedBinary: %v", err)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("slow attempt was not aborted quickly: elapsed=%s", elapsed)
	}

	gotBytes, err := os.ReadFile(gotPath)
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("downloaded payload mismatch: err=%v len=%d want=%d", err, len(gotBytes), len(payload))
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("attempts = %d, want 2", got)
	}
	if len(retryEvents) != 1 || retryEvents[0] != "2/3:Slow connection" {
		t.Fatalf("retryEvents = %v, want [2/3:Slow connection]", retryEvents)
	}

	mu.Lock()
	defer mu.Unlock()
	if attempt1HTTP != 2 {
		t.Fatalf("attempt 1 ProtoMajor = %d, want 2 (HTTP/2)", attempt1HTTP)
	}
	if len(remotePorts) != 2 || len(connIDs) != 2 {
		t.Fatalf("recorded remotePorts=%v connIDs=%v, want 2 entries each", remotePorts, connIDs)
	}
	if connIDs[0] == connIDs[1] {
		t.Fatalf("attempt 2 reused attempt 1 TCP connection (connID=%d)", connIDs[0])
	}
	if remotePorts[0] == remotePorts[1] {
		t.Fatalf("attempt 2 reused attempt 1 TCP remote port (%s)", remotePorts[0])
	}

	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || filepath.Join(tmpDir, entries[0].Name()) != gotPath {
		t.Fatalf("tmpDir leaked files after retry: %v (want only %s)", entries, filepath.Base(gotPath))
	}
}

func TestDownloadRetryOnCompleteStall(t *testing.T) {
	t.Parallel()

	payload := bytes.Repeat([]byte("stall-recovery-data-"), 4096)
	wantHex := sha256Hex(payload)

	cases := []struct {
		name        string
		sendHeaders bool
	}{
		{name: "body_stall", sendHeaders: true},
		{name: "header_stall", sendHeaders: false},
	}

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var attempts atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if attempts.Add(1) == 1 {
					if tc.sendHeaders {
						w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
						w.WriteHeader(http.StatusOK)
						if flusher, ok := w.(http.Flusher); ok {
							flusher.Flush()
						}
					}
					<-r.Context().Done()
					return
				}
				w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(payload)
			}))
			defer srv.Close()

			tmpDir := t.TempDir()
			var retryReasons []string
			gotPath, err := downloadVerifiedBinary(srv.Client(), srv.URL+"/hogman", "hogman", wantHex, tmpDir, downloadOptions{
				MaxAttempts:              3,
				LowSpeedWindow:           120 * time.Millisecond,
				LowSpeedLimitBytesPerSec: 64 << 10,
				FinalAttemptStallTimeout: 2 * time.Second,
				WatchdogTick:             15 * time.Millisecond,
				OnRetry: func(_, _ int, reason string) {
					retryReasons = append(retryReasons, reason)
				},
			})
			if err != nil {
				t.Fatalf("downloadVerifiedBinary: %v", err)
			}
			gotBytes, err := os.ReadFile(gotPath)
			if err != nil || !bytes.Equal(gotBytes, payload) {
				t.Fatalf("downloaded payload mismatch: err=%v len=%d", err, len(gotBytes))
			}
			if got := attempts.Load(); got != 2 {
				t.Fatalf("attempts = %d, want 2", got)
			}
			if len(retryReasons) != 1 || retryReasons[0] != "Connection stalled" {
				t.Fatalf("retryReasons = %v, want [Connection stalled]", retryReasons)
			}
			entries, _ := os.ReadDir(tmpDir)
			if len(entries) != 1 {
				t.Fatalf("expected 1 file in tmpDir, got %d", len(entries))
			}
		})
	}
}

func TestDownloadRetryOnTransientMidStreamError(t *testing.T) {
	t.Parallel()

	payload := bytes.Repeat([]byte("transient-eof-data-"), 4096)
	wantHex := sha256Hex(payload)

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) == 1 {
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload[:1024])
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush()
			}
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	tmpDir := t.TempDir()
	var retryReasons []string
	gotPath, err := downloadVerifiedBinary(srv.Client(), srv.URL+"/hogman", "hogman", wantHex, tmpDir, downloadOptions{
		MaxAttempts:              3,
		LowSpeedWindow:           500 * time.Millisecond,
		LowSpeedLimitBytesPerSec: 64 << 10,
		FinalAttemptStallTimeout: 2 * time.Second,
		OnRetry: func(_, _ int, reason string) {
			retryReasons = append(retryReasons, reason)
		},
	})
	if err != nil {
		t.Fatalf("downloadVerifiedBinary: %v", err)
	}
	gotBytes, err := os.ReadFile(gotPath)
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("downloaded payload mismatch: err=%v len=%d", err, len(gotBytes))
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("attempts = %d, want 2", got)
	}
	if len(retryReasons) != 1 || retryReasons[0] != "Connection interrupted" {
		t.Fatalf("retryReasons = %v, want [Connection interrupted]", retryReasons)
	}
	entries, _ := os.ReadDir(tmpDir)
	if len(entries) != 1 {
		t.Fatalf("expected 1 file in tmpDir, got %d", len(entries))
	}
}

func TestDownloadRetryOnTransientHTTP5xx(t *testing.T) {
	t.Parallel()

	payload := []byte("recovered-after-503")
	wantHex := sha256Hex(payload)

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if attempts.Add(1) == 1 {
			http.Error(w, "temporarily unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	tmpDir := t.TempDir()
	var retryReasons []string
	gotPath, err := downloadVerifiedBinary(srv.Client(), srv.URL+"/hogman", "hogman", wantHex, tmpDir, downloadOptions{
		MaxAttempts: 3,
		OnRetry: func(_, _ int, reason string) {
			retryReasons = append(retryReasons, reason)
		},
	})
	if err != nil {
		t.Fatalf("downloadVerifiedBinary: %v", err)
	}
	gotBytes, err := os.ReadFile(gotPath)
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("downloaded payload mismatch: err=%v len=%d", err, len(gotBytes))
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("attempts = %d, want 2", got)
	}
	if len(retryReasons) != 1 || retryReasons[0] != "Server returned HTTP 503" {
		t.Fatalf("retryReasons = %v, want [Server returned HTTP 503]", retryReasons)
	}
}

func TestDownloadFinalAttemptAllowsLegitimatelySlowTransfer(t *testing.T) {
	t.Parallel()

	// 8 KiB delivered at ~25 KiB/s (512 B every 20 ms -> ~320 ms total).
	// Attempts 1 and 2 abort at LowSpeedWindow (100 ms) because 25 KiB/s < 1 MiB/s.
	// Attempt 3 (final attempt) disables low-speed abort and completes cleanly.
	payload := bytes.Repeat([]byte("slow-dsl"), 1024) // 8 KiB
	wantHex := sha256Hex(payload)

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)

		const chunkSize = 512
		for off := 0; off < len(payload); off += chunkSize {
			end := off + chunkSize
			if end > len(payload) {
				end = len(payload)
			}
			if _, err := w.Write(payload[off:end]); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
			timer := time.NewTimer(20 * time.Millisecond)
			select {
			case <-r.Context().Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}))
	defer srv.Close()

	tmpDir := t.TempDir()
	var retries int
	gotPath, err := downloadVerifiedBinary(srv.Client(), srv.URL+"/hogman", "hogman", wantHex, tmpDir, downloadOptions{
		MaxAttempts:              3,
		LowSpeedWindow:           120 * time.Millisecond,
		LowSpeedLimitBytesPerSec: 1 << 20, // 1 MiB/s
		FinalAttemptStallTimeout: 2 * time.Second,
		WatchdogTick:             15 * time.Millisecond,
		OnRetry: func(_, _ int, _ string) {
			retries++
		},
	})
	if err != nil {
		t.Fatalf("expected final attempt to complete slow transfer, got error: %v", err)
	}
	gotBytes, err := os.ReadFile(gotPath)
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("downloaded payload mismatch: err=%v len=%d want=%d", err, len(gotBytes), len(payload))
	}
	if got := attempts.Load(); got != 3 {
		t.Fatalf("attempts = %d, want 3", got)
	}
	if retries != 2 {
		t.Fatalf("retries = %d, want 2", retries)
	}
	entries, _ := os.ReadDir(tmpDir)
	if len(entries) != 1 || filepath.Join(tmpDir, entries[0].Name()) != gotPath {
		t.Fatalf("tmpDir leaked files: %v", entries)
	}
}

func TestDownloadFinalAttemptStallStillFailsCleanly(t *testing.T) {
	t.Parallel()

	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.Header().Set("Content-Length", "4096")
		w.WriteHeader(http.StatusOK)
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		<-r.Context().Done()
	}))
	defer srv.Close()

	tmpDir := t.TempDir()
	_, err := downloadVerifiedBinary(srv.Client(), srv.URL+"/hogman", "hogman", strings.Repeat("aa", 32), tmpDir, downloadOptions{
		MaxAttempts:              2,
		LowSpeedWindow:           80 * time.Millisecond,
		LowSpeedLimitBytesPerSec: 64 << 10,
		FinalAttemptStallTimeout: 120 * time.Millisecond,
		WatchdogTick:             15 * time.Millisecond,
	})
	if err == nil {
		t.Fatal("expected stalled final attempt to fail")
	}
	if !strings.Contains(err.Error(), "stalled") {
		t.Fatalf("error = %q, want mention of stalled", err.Error())
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("attempts = %d, want 2", got)
	}
	if entries, _ := os.ReadDir(tmpDir); len(entries) != 0 {
		t.Fatalf("stalled download left temp files: %v", entries)
	}
}

func TestDownloadNonRetryableFailuresFailImmediately(t *testing.T) {
	t.Parallel()

	goodPayload := []byte("valid-binary-contents")
	wantHex := sha256Hex(goodPayload)

	t.Run("http_404", func(t *testing.T) {
		t.Parallel()
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts.Add(1)
			http.NotFound(w, nil)
		}))
		defer srv.Close()

		tmpDir := t.TempDir()
		var retries int
		_, err := downloadVerifiedBinary(srv.Client(), srv.URL+"/missing", "hogman", wantHex, tmpDir, downloadOptions{
			MaxAttempts: 3,
			OnRetry:     func(_, _ int, _ string) { retries++ },
		})
		if err == nil {
			t.Fatal("expected HTTP 404 error")
		}
		if attempts.Load() != 1 || retries != 0 {
			t.Fatalf("attempts=%d retries=%d, want 1 and 0", attempts.Load(), retries)
		}
		if entries, _ := os.ReadDir(tmpDir); len(entries) != 0 {
			t.Fatalf("left temp files: %v", entries)
		}
	})

	t.Run("http_403", func(t *testing.T) {
		t.Parallel()
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts.Add(1)
			http.Error(w, "forbidden", http.StatusForbidden)
		}))
		defer srv.Close()

		tmpDir := t.TempDir()
		var retries int
		_, err := downloadVerifiedBinary(srv.Client(), srv.URL+"/forbidden", "hogman", wantHex, tmpDir, downloadOptions{
			MaxAttempts: 3,
			OnRetry:     func(_, _ int, _ string) { retries++ },
		})
		if err == nil {
			t.Fatal("expected HTTP 403 error")
		}
		if attempts.Load() != 1 || retries != 0 {
			t.Fatalf("attempts=%d retries=%d, want 1 and 0", attempts.Load(), retries)
		}
		if entries, _ := os.ReadDir(tmpDir); len(entries) != 0 {
			t.Fatalf("left temp files: %v", entries)
		}
	})

	t.Run("sha256_mismatch", func(t *testing.T) {
		t.Parallel()
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("tampered-bytes"))
		}))
		defer srv.Close()

		tmpDir := t.TempDir()
		var retries int
		_, err := downloadVerifiedBinary(srv.Client(), srv.URL+"/bad", "hogman", wantHex, tmpDir, downloadOptions{
			MaxAttempts: 3,
			OnRetry:     func(_, _ int, _ string) { retries++ },
		})
		if err == nil || !strings.Contains(err.Error(), "SHA-256") {
			t.Fatalf("err = %v, want SHA-256 verification error", err)
		}
		if attempts.Load() != 1 || retries != 0 {
			t.Fatalf("attempts=%d retries=%d, want 1 and 0", attempts.Load(), retries)
		}
		if entries, _ := os.ReadDir(tmpDir); len(entries) != 0 {
			t.Fatalf("left temp files: %v", entries)
		}
	})

	t.Run("size_limit_exceeded_known_length", func(t *testing.T) {
		t.Parallel()
		var attempts atomic.Int32
		big := bytes.Repeat([]byte("x"), 2048)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts.Add(1)
			w.Header().Set("Content-Length", strconv.Itoa(len(big)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(big)
		}))
		defer srv.Close()

		tmpDir := t.TempDir()
		var retries int
		_, err := downloadVerifiedBinary(srv.Client(), srv.URL+"/big", "hogman", wantHex, tmpDir, downloadOptions{
			MaxAttempts: 3,
			MaxBytes:    1024,
			OnRetry:     func(_, _ int, _ string) { retries++ },
		})
		if err == nil || !strings.Contains(err.Error(), "size limit") {
			t.Fatalf("err = %v, want size limit error", err)
		}
		if attempts.Load() != 1 || retries != 0 {
			t.Fatalf("attempts=%d retries=%d, want 1 and 0", attempts.Load(), retries)
		}
		if entries, _ := os.ReadDir(tmpDir); len(entries) != 0 {
			t.Fatalf("left temp files: %v", entries)
		}
	})

	t.Run("size_limit_exceeded_chunked", func(t *testing.T) {
		t.Parallel()
		var attempts atomic.Int32
		chunk := bytes.Repeat([]byte("y"), 600)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusOK)
			flusher, _ := w.(http.Flusher)
			for i := 0; i < 4; i++ {
				_, _ = w.Write(chunk)
				if flusher != nil {
					flusher.Flush()
				}
			}
		}))
		defer srv.Close()

		tmpDir := t.TempDir()
		var retries int
		_, err := downloadVerifiedBinary(srv.Client(), srv.URL+"/big-chunked", "hogman", wantHex, tmpDir, downloadOptions{
			MaxAttempts: 3,
			MaxBytes:    1024,
			OnRetry:     func(_, _ int, _ string) { retries++ },
		})
		if err == nil || !strings.Contains(err.Error(), "size limit") {
			t.Fatalf("err = %v, want size limit error", err)
		}
		if attempts.Load() != 1 || retries != 0 {
			t.Fatalf("attempts=%d retries=%d, want 1 and 0", attempts.Load(), retries)
		}
		if entries, _ := os.ReadDir(tmpDir); len(entries) != 0 {
			t.Fatalf("left temp files: %v", entries)
		}
	})

	t.Run("redirect_disallowed_host", func(t *testing.T) {
		t.Parallel()
		var attempts atomic.Int32
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			http.Redirect(w, r, "https://evil.example/hogman", http.StatusFound)
		}))
		defer srv.Close()

		host := strings.TrimPrefix(srv.URL, "https://")
		client, err := HTTPClient("", testCertPEM(srv), host, 10*time.Second)
		if err != nil {
			t.Fatalf("HTTPClient: %v", err)
		}

		tmpDir := t.TempDir()
		var retries int
		_, err = downloadVerifiedBinary(client, srv.URL+"/redir", "hogman", wantHex, tmpDir, downloadOptions{
			MaxAttempts: 3,
			OnRetry:     func(_, _ int, _ string) { retries++ },
		})
		if err == nil || !strings.Contains(err.Error(), "refusing redirect") {
			t.Fatalf("err = %v, want refusing redirect error", err)
		}
		if attempts.Load() != 1 || retries != 0 {
			t.Fatalf("attempts=%d retries=%d, want 1 and 0", attempts.Load(), retries)
		}
		if entries, _ := os.ReadDir(tmpDir); len(entries) != 0 {
			t.Fatalf("left temp files: %v", entries)
		}
	})
}

func TestPruneStaleUpdateDirs(t *testing.T) {
	t.Parallel()

	parentDir := t.TempDir()
	oldTime := time.Now().Add(-2 * time.Hour)

	oldDir := filepath.Join(parentDir, ".hogman-update-old123")
	if err := os.Mkdir(oldDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(oldDir, "download-partial"), []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(oldDir, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	freshDir := filepath.Join(parentDir, ".hogman-update-fresh456")
	if err := os.Mkdir(freshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	freshFile := filepath.Join(freshDir, "download-active")
	if err := os.WriteFile(freshFile, []byte("in-progress"), 0o600); err != nil {
		t.Fatal(err)
	}

	unrelatedDir := filepath.Join(parentDir, "other-dir")
	if err := os.Mkdir(unrelatedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(unrelatedDir, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	regularFile := filepath.Join(parentDir, ".hogman-update-file")
	if err := os.WriteFile(regularFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(regularFile, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}

	var symPath string
	if runtime.GOOS != "windows" {
		symPath = filepath.Join(parentDir, ".hogman-update-symlink")
		if err := os.Symlink(unrelatedDir, symPath); err != nil {
			t.Fatal(err)
		}
	}

	pruneStaleUpdateDirs(parentDir, time.Hour)

	if _, err := os.Stat(oldDir); !os.IsNotExist(err) {
		t.Fatalf("expected stale dir %s to be removed, stat err=%v", oldDir, err)
	}
	if _, err := os.Stat(freshFile); err != nil {
		t.Fatalf("expected fresh update dir and file to remain: %v", err)
	}
	if _, err := os.Stat(unrelatedDir); err != nil {
		t.Fatalf("expected unrelated dir to remain: %v", err)
	}
	if _, err := os.Stat(regularFile); err != nil {
		t.Fatalf("expected regular file to remain: %v", err)
	}
	if symPath != "" {
		if _, err := os.Lstat(symPath); err != nil {
			t.Fatalf("expected symlink to remain untouched: %v", err)
		}
	}
}

func TestFormatTransferSpeedAndProgress(t *testing.T) {
	t.Parallel()

	speedCases := []struct {
		bps  float64
		want string
	}{
		{bps: -1, want: ""},
		{bps: 0, want: ""},
		{bps: math.NaN(), want: ""},
		{bps: math.Inf(1), want: ""},
		{bps: 512, want: "0.5 KB/s"},
		{bps: 18.4 * 1024, want: "18.4 KB/s"},
		{bps: 64 * 1024, want: "64.0 KB/s"},
		{bps: 512.5 * 1024, want: "512.5 KB/s"},
		{bps: 1024 * 1024, want: "1.0 MB/s"},
		{bps: 28.5 * 1024 * 1024, want: "28.5 MB/s"},
	}
	for _, tc := range speedCases {
		if got := formatTransferSpeed(tc.bps); got != tc.want {
			t.Errorf("formatTransferSpeed(%v) = %q, want %q", tc.bps, got, tc.want)
		}
	}

	doneBytes := int64(124 * 1024 * 1024 / 10)  // 12.4 MiB
	totalBytes := int64(299 * 1024 * 1024 / 10) // 29.9 MiB
	got := formatDownloadProgress("hogman-Darwin-arm64", doneBytes, totalBytes, "28.5 MB/s")
	want := "Downloading hogman-Darwin-arm64 (12.4 / 29.9 MB, 41%, 28.5 MB/s)"
	if got != want {
		t.Errorf("formatDownloadProgress = %q, want %q", got, want)
	}

	gotNoSpeed := formatDownloadProgress("hogman-Darwin-arm64", 1<<20, 10<<20, "")
	wantNoSpeed := "Downloading hogman-Darwin-arm64 (1.0 / 10.0 MB, 10%)"
	if gotNoSpeed != wantNoSpeed {
		t.Errorf("formatDownloadProgress(no speed) = %q, want %q", gotNoSpeed, wantNoSpeed)
	}

	gotUnknownTotal := formatDownloadProgress("hogman-Darwin-arm64", doneBytes, -1, "18.2 KB/s")
	wantUnknownTotal := "Downloading hogman-Darwin-arm64 (12.4 MB, 18.2 KB/s)"
	if gotUnknownTotal != wantUnknownTotal {
		t.Errorf("formatDownloadProgress(unknown total) = %q, want %q", gotUnknownTotal, wantUnknownTotal)
	}

	// Verify transferSpeedTracker rolling window reflects recent slowdown and resets cleanly.
	tr := newTransferSpeedTracker(2 * time.Second)
	t0 := time.Date(2026, 12, 13, 12, 0, 0, 0, time.UTC)
	if rate := tr.Update(t0, 1<<20); rate != 0 {
		t.Fatalf("first sample rate = %v, want 0", rate)
	}
	if rate := tr.Update(t0.Add(time.Second), 11<<20); math.Abs(rate-float64(10<<20)) > 1 {
		t.Fatalf("fast phase rate = %v, want ~10 MiB/s", rate)
	}
	// Stall down to 10 KiB/s for the next 2 seconds so the fast burst ages out.
	tr.Update(t0.Add(2*time.Second), (11<<20)+(10<<10))
	rate := tr.Update(t0.Add(3*time.Second), (11<<20)+(20<<10))
	if math.Abs(rate-float64(10<<10)) > 1 {
		t.Fatalf("slow phase rolling rate = %v, want ~10 KiB/s", rate)
	}
	// Simulate retry starting over from smaller done byte count.
	tr.Reset()
	if rate := tr.Update(t0.Add(4*time.Second), 64<<10); rate != 0 {
		t.Fatalf("post-reset first sample rate = %v, want 0", rate)
	}
	rate = tr.Update(t0.Add(4500*time.Millisecond), (64<<10)+(5<<20))
	if math.Abs(rate-float64(10<<20)) > 1 {
		t.Fatalf("post-reset rate = %v, want ~10 MiB/s", rate)
	}
}
