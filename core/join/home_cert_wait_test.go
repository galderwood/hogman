package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/galderwood/hogman/core/join/internal/penapi"
)

func TestHomeCertWaitFormattingAndNetworkDecode(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		secs int
		want string
	}{
		{0, "a few minutes"},
		{45, "about 1 minute"},
		{600, "about 10 minutes"},
		{900, "about 15 minutes"},
		{3600, "about 1 hour"},
		{7200, "about 2 hours"},
	} {
		if got := formatCertRetryWait(tc.secs); got != tc.want {
			t.Errorf("formatCertRetryWait(%d) = %q, want %q", tc.secs, got, tc.want)
		}
	}

	errCap := formatHomeCertWaitError("oak.pens.example.test", "https://home.oak.pens.example.test", &penapi.HomeCertStatus{
		State:         "capacity_wait",
		RetryAfterSec: 900,
	})
	if errCap == nil || !strings.Contains(errCap.Error(), "HTTPS certificate is still being issued (capacity)") ||
		!strings.Contains(errCap.Error(), "about 15 minutes") ||
		!strings.Contains(errCap.Error(), "https://home.oak.pens.example.test") {
		t.Fatalf("formatHomeCertWaitError(capacity_wait) = %v", errCap)
	}

	errIss := formatHomeCertWaitError("oak.pens.example.test", "https://home.oak.pens.example.test", &penapi.HomeCertStatus{
		State: "issuing",
	})
	if errIss == nil || !strings.Contains(errIss.Error(), "HTTPS certificate is still being issued; try again in a minute") {
		t.Fatalf("formatHomeCertWaitError(issuing) = %v", errIss)
	}

	// Verify /hogman/v1/network decodes home_cert cleanly via penapi.FetchNetwork.
	payload, _ := json.Marshal(map[string]any{
		"zone":         "oak.pens.example.test",
		"login_server": "https://oak.gate.example.test",
		"cert_mode":    "public",
		"portal":       "https://home.oak.pens.example.test",
		"dns_server":   "100.64.0.1",
		"home_cert": map[string]any{
			"state":           "capacity_wait",
			"retry_after_sec": 900,
		},
	})
	hcClient := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://oak.gate.example.test/hogman/v1/network" {
			return &http.Response{StatusCode: http.StatusNotFound, Body: io.NopCloser(strings.NewReader("")), Header: make(http.Header)}, nil
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(string(payload))),
			Header:     http.Header{"Content-Type": {"application/json"}},
		}, nil
	})}
	netInfo, err := penapi.FetchNetwork(hcClient, "oak.gate.example.test")
	if err != nil {
		t.Fatalf("FetchNetwork: %v", err)
	}
	if netInfo.HomeCert == nil || netInfo.HomeCert.State != "capacity_wait" || netInfo.HomeCert.RetryAfterSec != 900 {
		t.Fatalf("FetchNetwork HomeCert = %+v, want capacity_wait 900s", netInfo.HomeCert)
	}
}
