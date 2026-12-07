package mobile

import (
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
)

func FuzzParseLinkJSON(f *testing.F) {
	f.Add("https://bobo.gate.example.com/join#t=abc123456")
	f.Add("https://bobo.gate.example.com/join#k=xyz123456&for=share")
	f.Add("https://bobo.gate.example.com/\x7fjoin#t=secret99999")
	f.Add("hogman://join#t=abc123456")
	f.Add("")
	const secretSentinel = "S3CR3T_FRAG_TOKEN_99999"
	c := NewController()
	f.Fuzz(func(t *testing.T, raw string) {
		out := c.ParseLinkJSON(raw)
		var env jsonEnvelope
		if err := json.Unmarshal([]byte(out), &env); err != nil {
			t.Fatalf("ParseLinkJSON returned invalid JSON %q: %v", out, err)
		}
		// Attach a unique secret sentinel in the URL fragment of the fuzzed prefix
		// so arbitrary short substrings (e.g. "ttps:/" matching static error text)
		// do not cause false positives while real fragment leaks are always caught.
		prefix, _, _ := strings.Cut(raw, "#")
		for _, candidate := range []string{
			prefix + "#k=" + secretSentinel,
			prefix + "#t=" + secretSentinel,
		} {
			out2 := c.ParseLinkJSON(candidate)
			var env2 jsonEnvelope
			if err := json.Unmarshal([]byte(out2), &env2); err != nil {
				t.Fatalf("ParseLinkJSON(%q) returned invalid JSON %q: %v", candidate, out2, err)
			}
			if strings.Contains(env2.Error, secretSentinel) {
				t.Fatalf("ParseLinkJSON leaked fragment sentinel into error %q for input %q", env2.Error, candidate)
			}
		}
	})
}

func FuzzParseUpstreamDNSJSON(f *testing.F) {
	f.Add(`["1.1.1.1","8.8.8.8"]`)
	f.Add(`[]`)
	f.Add(`not-json`)
	f.Fuzz(func(t *testing.T, raw string) {
		_, _ = ParseUpstreamDNSJSON(raw)
	})
}

func FuzzSplitDNSResolveWire(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00})
	stub := NewSplitDNSStub("bobo.pens.example.com", nil)
	stub.forwardPen = func(_ context.Context, raw []byte, _ netip.Addr) ([]byte, error) {
		return nil, nil
	}
	stub.forwardUpstream = func(_ context.Context, raw []byte, _ []netip.Addr) ([]byte, error) {
		return nil, nil
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		_, _ = stub.ResolveWire(context.Background(), raw)
	})
}
