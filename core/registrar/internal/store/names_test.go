package store

import (
	"path/filepath"
	"testing"
)

func TestNamesByDeviceAndNamesUnder(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.DB().Close() })

	alice := &Member{Handle: "alice", Role: "owner", Status: "active"}
	if err := st.InsertMember(alice); err != nil {
		t.Fatalf("InsertMember: %v", err)
	}
	d1 := &Device{MemberID: alice.ID, Kind: "server", Name: "srv1", HSNodeID: "n1", IPv4: "100.64.0.10"}
	if err := st.InsertDevice(d1); err != nil {
		t.Fatalf("InsertDevice d1: %v", err)
	}
	d2 := &Device{MemberID: alice.ID, Kind: "server", Name: "srv2", HSNodeID: "n2", IPv4: "100.64.0.11"}
	if err := st.InsertDevice(d2); err != nil {
		t.Fatalf("InsertDevice d2: %v", err)
	}

	for _, tc := range []struct {
		name string
		dev  int64
	}{
		{"blog", d1.ID},
		{"api.blog", d1.ID},
		{"v2.api.blog", d1.ID},
		{"myblog", d2.ID},
		{"photos", d2.ID},
	} {
		devID := tc.dev
		if err := st.UpsertName(tc.name, alice.ID, &devID, ""); err != nil {
			t.Fatalf("UpsertName(%q): %v", tc.name, err)
		}
	}

	gotDev1, err := st.NamesByDevice(d1.ID)
	if err != nil {
		t.Fatalf("NamesByDevice(d1): %v", err)
	}
	if len(gotDev1) != 3 {
		t.Fatalf("NamesByDevice(d1) len = %d, want 3", len(gotDev1))
	}

	gotUnder, err := st.NamesUnder("blog")
	if err != nil {
		t.Fatalf("NamesUnder(blog): %v", err)
	}
	wantUnder := []string{"api.blog", "blog", "v2.api.blog"}
	if len(gotUnder) != len(wantUnder) {
		t.Fatalf("NamesUnder(blog) len = %d, want %d", len(gotUnder), len(wantUnder))
	}
	for i, w := range wantUnder {
		if gotUnder[i].Name != w {
			t.Fatalf("NamesUnder(blog)[%d] = %q, want %q", i, gotUnder[i].Name, w)
		}
	}

	// SQL LIKE metacharacters must be escaped literally and never match arbitrary rows.
	gotWild, err := st.NamesUnder("%")
	if err != nil {
		t.Fatalf("NamesUnder(%%): %v", err)
	}
	if len(gotWild) != 0 {
		t.Fatalf("NamesUnder(%%) matched %d rows, want 0", len(gotWild))
	}
}
