package shortcode

import "testing"

func TestGenerateCanonicalizeAndFormat(t *testing.T) {
	code, err := Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if len(code) != Length {
		t.Fatalf("len(Generate()) = %d, want %d", len(code), Length)
	}
	got, ok := Canonicalize(code)
	if !ok || got != code {
		t.Fatalf("Canonicalize(%q) = (%q, %v), want (%q, true)", code, got, ok, code)
	}
	formatted := Format(code)
	if len(formatted) != Length+2 || formatted[4] != '-' || formatted[9] != '-' {
		t.Fatalf("Format(%q) = %q, want xxxx-xxxx-xxxx", code, formatted)
	}
	got2, ok := Canonicalize(formatted)
	if !ok || got2 != code {
		t.Fatalf("Canonicalize(Format(%q)) = (%q, %v), want (%q, true)", code, got2, ok, code)
	}
}

func TestCanonicalizeConfusablesAndRejection(t *testing.T) {
	// Confusables: O/o -> 0, I/i/L/l -> 1, uppercase, ASCII/Unicode dashes.
	got, ok := Canonicalize("  OIIL–2345—ABCD  ")
	if !ok || got != "01112345abcd" {
		t.Fatalf("Canonicalize confusables = (%q, %v), want (01112345abcd, true)", got, ok)
	}
	bad := []string{
		"",
		"   ",
		"2345-6789-abc",   // too short
		"2345-6789-abcde", // too long
		"2345-6789-abcu",  // 'u' excluded from Crockford base32
		"2345 6789 abcd",  // interior space rejected
		"2345-6789-abcé",  // non-ASCII
	}
	for _, in := range bad {
		if c, ok := Canonicalize(in); ok {
			t.Errorf("Canonicalize(%q) = (%q, true), want false", in, c)
		}
	}
}
