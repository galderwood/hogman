package acme

import (
	"context"
	"testing"
)

type precheckCaptureBackend struct {
	stubACMEBackend
	checked []string
}

func (b *precheckCaptureBackend) CheckTXT(_ context.Context, fqdn string) error {
	b.checked = append(b.checked, fqdn)
	return nil
}

func TestPrecheckDNSStripsWildcardPrefix(t *testing.T) {
	b := &precheckCaptureBackend{}
	wild := &HomeCertManager{
		cfg:  HomeConfig{Backend: b},
		host: "*.gate.hogman.test",
	}
	if err := wild.precheckDNS(context.Background()); err != nil {
		t.Fatalf("wildcard precheckDNS: %v", err)
	}
	plain := &HomeCertManager{
		cfg:  HomeConfig{Backend: b},
		host: "home.pen.hogman.test",
	}
	if err := plain.precheckDNS(context.Background()); err != nil {
		t.Fatalf("plain precheckDNS: %v", err)
	}
	want := []string{
		"_acme-challenge.gate.hogman.test",
		"_acme-challenge.home.pen.hogman.test",
	}
	if len(b.checked) != len(want) {
		t.Fatalf("checked = %v, want %v", b.checked, want)
	}
	for i := range want {
		if b.checked[i] != want[i] {
			t.Fatalf("checked[%d] = %q, want %q", i, b.checked[i], want[i])
		}
	}
}
