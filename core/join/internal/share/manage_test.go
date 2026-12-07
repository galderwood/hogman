package share

import (
	"bytes"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/ui"
)

func TestShareStopCommand(t *testing.T) {
	if got := shareStopCommand("windows", "win-test"); got != `~\hogman.exe share stop win-test` {
		t.Fatalf("windows shareStopCommand = %q", got)
	}
	if got := shareStopCommand("darwin", "blog"); got != "hogman share stop blog" {
		t.Fatalf("darwin shareStopCommand = %q", got)
	}
}

func TestResolveMintedServerAuthKeyRedeemsShortCode(t *testing.T) {
	var gotToken, gotPurpose string
	returnKind := "server"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/hogman/v1/redeem" {
			http.NotFound(w, r)
			return
		}
		var body struct {
			Token   string `json:"token"`
			Purpose string `json:"purpose"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		gotToken = body.Token
		gotPurpose = body.Purpose
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"handle":   "dave",
			"kind":     returnKind,
			"auth_key": "hskey-auth-fresh-server",
		})
	}))
	defer srv.Close()

	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	host := strings.TrimPrefix(srv.URL, "https://")
	u := &ui.UI{Out: &bytes.Buffer{}, Err: &bytes.Buffer{}}

	// 1. Short #s= join_link + code without auth_key redeems as hmo_<canon> with purpose=share.
	key, err := resolveMintedServerAuthKey(deviceMintResponse{
		Code:     "k7m4-p9x2-q3w8",
		JoinLink: "https://" + host + "/join#s=k7m4-p9x2-q3w8",
	}, "bobo.pens.example.test", host, caPEM, u)
	if err != nil {
		t.Fatalf("resolveMintedServerAuthKey(#s=): %v", err)
	}
	if key != "hskey-auth-fresh-server" {
		t.Fatalf("key = %q, want hskey-auth-fresh-server", key)
	}
	if gotToken != "hmo_k7m4p9x2q3w8" || gotPurpose != "share" {
		t.Fatalf("redeem payload = (%q, %q), want (hmo_k7m4p9x2q3w8, share)", gotToken, gotPurpose)
	}

	// 2. Code-only response (no join_link) also canonicalizes to hmo_<canon>.
	gotToken, gotPurpose = "", ""
	key, err = resolveMintedServerAuthKey(deviceMintResponse{
		Code: "K7M4-O9L2-Q3W8",
	}, "bobo.pens.example.test", host, caPEM, u)
	if err != nil {
		t.Fatalf("resolveMintedServerAuthKey(code-only): %v", err)
	}
	if key != "hskey-auth-fresh-server" || gotToken != "hmo_k7m40912q3w8" || gotPurpose != "share" {
		t.Fatalf("code-only got key=%q token=%q purpose=%q", key, gotToken, gotPurpose)
	}

	// 3. Rejects if server unexpectedly responds with non-server kind.
	returnKind = "personal"
	if _, err := resolveMintedServerAuthKey(deviceMintResponse{
		Code: "k7m4-p9x2-q3w8",
	}, "bobo.pens.example.test", host, caPEM, u); err == nil {
		t.Fatalf("expected error when redeem returns non-server kind")
	}
}
