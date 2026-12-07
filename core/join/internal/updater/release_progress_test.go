package updater

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestDownloadVerifiedBinaryURLWithProgress(t *testing.T) {
	t.Parallel()
	payload := strings.Repeat("hogman-bin-data-", 4096) // 64 KiB
	sum := sha256.Sum256([]byte(payload))
	wantHex := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(payload))
	}))
	defer srv.Close()

	var calls int
	var lastDone, lastTotal int64
	gotPath, err := DownloadVerifiedBinaryURLWithProgress(srv.Client(), srv.URL+"/hogman", "hogman", wantHex, t.TempDir(), func(done, total int64) {
		if done < lastDone {
			t.Errorf("progress went backwards: %d < %d", done, lastDone)
		}
		calls++
		lastDone = done
		lastTotal = total
	})
	if err != nil {
		t.Fatalf("DownloadVerifiedBinaryURLWithProgress: %v", err)
	}
	if gotPath == "" {
		t.Fatal("expected non-empty downloaded path")
	}
	if calls == 0 || lastDone != int64(len(payload)) || lastTotal != int64(len(payload)) {
		t.Fatalf("progress calls=%d done=%d total=%d, want calls>0 done=total=%d", calls, lastDone, lastTotal, len(payload))
	}
}
