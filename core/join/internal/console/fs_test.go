package console

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func setupTestHome(t *testing.T) (homeDir, outsideDir, configBase, sharesBase, hostsBase string) {
	t.Helper()
	tmp := t.TempDir()
	homeDir = filepath.Join(tmp, "home")
	outsideDir = filepath.Join(tmp, "outside")
	configBase = filepath.Join(homeDir, "hogman-config")
	sharesBase = filepath.Join(homeDir, "hogman-shares")
	hostsBase = filepath.Join(homeDir, "hogman-hosts")

	for _, dir := range []string{
		filepath.Join(homeDir, "Photos", "Summer"),
		filepath.Join(homeDir, "Documents"),
		filepath.Join(homeDir, ".ssh"),
		filepath.Join(homeDir, "Photos", ".git"),
		filepath.Join(homeDir, "Library", "Application Support", "hogman"),
		filepath.Join(homeDir, "AppData", "Roaming", "hogman"),
		configBase,
		sharesBase,
		hostsBase,
		filepath.Join(outsideDir, "secret"),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(homeDir, "Photos", "pic.jpg"), []byte("img"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outsideDir, "secret", "key.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	return homeDir, outsideDir, configBase, sharesBase, hostsBase
}

func TestValidateShareFolderConfinedThroughOpenRoot(t *testing.T) {
	homeDir, outsideDir, configBase, sharesBase, hostsBase := setupTestHome(t)
	protected := []string{configBase, sharesBase, hostsBase}

	// Valid subfolders (absolute, relative, ~-prefixed) succeed.
	realHome, err := filepath.EvalSymlinks(homeDir)
	if err != nil {
		t.Fatal(err)
	}
	wantPhotos := filepath.Join(realHome, "Photos")
	for _, input := range []string{
		filepath.Join(homeDir, "Photos"),
		wantPhotos,
		"Photos",
		"~/Photos",
	} {
		got, err := ValidateShareFolder(homeDir, input, protected...)
		if err != nil {
			t.Errorf("ValidateShareFolder(%q) unexpected error: %v", input, err)
		}
		if got != wantPhotos {
			t.Errorf("ValidateShareFolder(%q) = %q, want %q", input, got, wantPhotos)
		}
	}

	// Reject $HOME, ~, /, system roots, traversal, dot-dirs, ~/Library, ~/AppData,
	// ConfigBase, SharesBase, HostsBase.
	blockedCases := []string{
		homeDir,
		realHome,
		"~",
		".",
		"/",
		"/etc",
		"/var",
		"/proc",
		"/sys",
		"/dev",
		"/root",
		outsideDir,
		filepath.Join(homeDir, "..", "outside"),
		"../outside",
		filepath.Join(homeDir, ".ssh"),
		".ssh",
		filepath.Join(homeDir, "Photos", ".git"),
		"Photos/.git",
		filepath.Join(homeDir, "Library"),
		filepath.Join(homeDir, "Library", "Application Support", "hogman"),
		filepath.Join(homeDir, "AppData"),
		filepath.Join(homeDir, "AppData", "Roaming", "hogman"),
		configBase,
		sharesBase,
		hostsBase,
	}
	for _, bad := range blockedCases {
		got, err := ValidateShareFolder(homeDir, bad, protected...)
		if err == nil {
			t.Errorf("ValidateShareFolder(%q) succeeded with %q; expected refusal", bad, got)
		}
		if !errors.Is(err, ErrFolderForbidden) {
			t.Errorf("ValidateShareFolder(%q) error = %v, want ErrFolderForbidden", bad, err)
		}
	}

	// Non-existent folder inside home returns an error (not forbidden).
	if _, err := ValidateShareFolder(homeDir, filepath.Join(homeDir, "DoesNotExist"), protected...); err == nil {
		t.Error("expected error for non-existent folder")
	}

	// Regular file inside home is not a directory.
	if _, err := ValidateShareFolder(homeDir, filepath.Join(homeDir, "Photos", "pic.jpg"), protected...); err == nil {
		t.Error("expected error for regular file")
	}
}

func TestOpenRootRefusesEscapingAndBlockedSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks require elevated privileges on Windows")
	}
	homeDir, outsideDir, configBase, sharesBase, hostsBase := setupTestHome(t)
	protected := []string{configBase, sharesBase, hostsBase}

	symlinks := map[string]string{
		"escape-abs":      outsideDir,
		"escape-rel":      filepath.Join("..", "outside", "secret"),
		"link-abs-inside": filepath.Join(homeDir, "Photos"),
		"link-ssh":        ".ssh",
		"link-library":    "Library",
		"link-hosts":      "hogman-hosts",
		"link-self":       ".",
		"link-safe":       "Photos",
	}
	for name, target := range symlinks {
		if err := os.Symlink(target, filepath.Join(homeDir, name)); err != nil {
			t.Fatal(err)
		}
	}

	// Escaping, absolute, and blocked relative symlinks MUST be refused by both ValidateShareFolder and ListFolders.
	for _, name := range []string{"escape-abs", "escape-rel", "link-abs-inside", "link-ssh", "link-library", "link-hosts"} {
		if got, err := ValidateShareFolder(homeDir, name, protected...); err == nil {
			t.Errorf("ValidateShareFolder(%q) succeeded with %q; expected refusal", name, got)
		}
		if listing, err := ListFolders(homeDir, name, protected...); err == nil {
			t.Errorf("ListFolders(%q) succeeded with %+v; expected refusal", name, listing)
		}
	}

	// Symlink back to $HOME itself cannot be shared.
	if got, err := ValidateShareFolder(homeDir, "link-self", protected...); err == nil {
		t.Errorf("ValidateShareFolder(link-self) succeeded with %q; expected refusal", got)
	}

	// Safe relative intra-home symlink resolves cleanly inside realHome.
	realHome, _ := filepath.EvalSymlinks(homeDir)
	gotSafe, err := ValidateShareFolder(homeDir, "link-safe", protected...)
	if err != nil {
		t.Fatalf("ValidateShareFolder(link-safe) unexpected error: %v", err)
	}
	if gotSafe != filepath.Join(realHome, "Photos") {
		t.Errorf("ValidateShareFolder(link-safe) = %q, want %q", gotSafe, filepath.Join(realHome, "Photos"))
	}

	// ListFolders(homeDir, "") must omit hidden dirs, Library, AppData, ConfigBase,
	// SharesBase, HostsBase, escaping/absolute symlinks, and symlinks to blocked dirs.
	listing, err := ListFolders(homeDir, "", protected...)
	if err != nil {
		t.Fatalf("ListFolders root error: %v", err)
	}
	seen := make(map[string]bool)
	for _, d := range listing.Dirs {
		seen[d.Name] = true
	}
	for _, hidden := range []string{".ssh", "Library", "AppData", "hogman-config", "hogman-shares", "hogman-hosts", "escape-abs", "escape-rel", "link-abs-inside", "link-ssh", "link-library", "link-hosts", "link-self"} {
		if seen[hidden] {
			t.Errorf("ListFolders leaked blocked directory %q", hidden)
		}
	}
	for _, visible := range []string{"Photos", "Documents", "link-safe"} {
		if !seen[visible] {
			t.Errorf("ListFolders missing expected visible directory %q (got %v)", visible, listing.Dirs)
		}
	}

	// Listing Photos counts pic.jpg and hides .git.
	subListing, err := ListFolders(homeDir, "Photos", protected...)
	if err != nil {
		t.Fatalf("ListFolders(Photos) error: %v", err)
	}
	if subListing.FileCount != 1 {
		t.Errorf("ListFolders(Photos).FileCount = %d, want 1", subListing.FileCount)
	}
	for _, d := range subListing.Dirs {
		if d.Name == ".git" {
			t.Error("ListFolders(Photos) leaked .git")
		}
	}
}

func TestListFoldersTooManyEntriesRefused(t *testing.T) {
	homeDir, _, configBase, sharesBase, hostsBase := setupTestHome(t)

	// 1. More than maxFoldersReturned subdirectories returns ErrTooManyEntries (never partial).
	manyDirs := filepath.Join(homeDir, "ManyFolders")
	if err := os.MkdirAll(manyDirs, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxFoldersReturned+1; i++ {
		name := filepath.Join(manyDirs, "dir-"+string(rune('a'+(i/676)%26))+string(rune('a'+(i/26)%26))+string(rune('a'+i%26)))
		if err := os.Mkdir(name, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	listing, err := ListFolders(homeDir, "ManyFolders", configBase, sharesBase, hostsBase)
	if !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("ListFolders(ManyFolders) error = %v, want ErrTooManyEntries", err)
	}
	if len(listing.Dirs) != 0 {
		t.Errorf("ListFolders(ManyFolders) must not return partial dirs, got %d", len(listing.Dirs))
	}

	// 2. More than maxDirEntriesToRead total entries returns ErrTooManyEntries.
	manyFiles := filepath.Join(homeDir, "ManyFiles")
	if err := os.MkdirAll(manyFiles, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxDirEntriesToRead+1; i++ {
		name := filepath.Join(manyFiles, "f-"+string(rune('a'+(i/676)%26))+string(rune('a'+(i/26)%26))+string(rune('a'+i%26))+".txt")
		f, cerr := os.Create(name)
		if cerr != nil {
			t.Fatal(cerr)
		}
		_ = f.Close()
	}
	listing, err = ListFolders(homeDir, "ManyFiles", configBase, sharesBase, hostsBase)
	if !errors.Is(err, ErrTooManyEntries) {
		t.Fatalf("ListFolders(ManyFiles) error = %v, want ErrTooManyEntries", err)
	}
	if len(listing.Dirs) != 0 || listing.FileCount != 0 {
		t.Errorf("ListFolders(ManyFiles) must return zero FolderListing on refusal, got %+v", listing)
	}
}

func TestCaseInsensitiveWithinRootAndSameFileProtectedDirs(t *testing.T) {
	// L-1: case-insensitive withinRoot on darwin and windows, case-sensitive on linux.
	if !withinRootForGOOS("darwin", "/tmp/home/hogman-hosts", "/tmp/home/HOGMAN-HOSTS") {
		t.Error("darwin withinRoot must match case variants")
	}
	if !withinRootForGOOS("darwin", "/tmp/home/hogman-hosts", "/tmp/home/HOGMAN-HOSTS/sub") {
		t.Error("darwin withinRoot must match case-variant descendants")
	}
	if !withinRootForGOOS("windows", "/tmp/home/hogman-hosts", "/tmp/home/HOGMAN-HOSTS") {
		t.Error("windows withinRoot must match case variants")
	}
	if withinRootForGOOS("linux", "/tmp/home/hogman-hosts", "/tmp/home/HOGMAN-HOSTS") {
		t.Error("linux withinRoot should remain case-sensitive")
	}

	// Verify real protectedDir ancestor/case-variant refusal through ValidateShareFolder and os.SameFile.
	homeDir, _, configBase, sharesBase, hostsBase := setupTestHome(t)
	nested := filepath.Join(hostsBase, "nested")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	realHome, _ := filepath.EvalSymlinks(homeDir)
	realNested, _ := filepath.EvalSymlinks(nested)

	// os.SameFile ancestor check blocks nested even if path string didn't match.
	hostsInfo, err := os.Stat(hostsBase)
	if err != nil {
		t.Fatal(err)
	}
	nestedInfo, err := os.Stat(realNested)
	if err != nil {
		t.Fatal(err)
	}
	syntheticProtected := []resolvedProtectedDir{{
		path: filepath.Join(realHome, "unrelated-synthetic-name"),
		info: hostsInfo,
	}}
	if err := checkProtectedDirsResolved(realHome, realNested, nestedInfo, syntheticProtected, true); !errors.Is(err, ErrFolderForbidden) {
		t.Errorf("checkProtectedDirsResolved os.SameFile ancestor check = %v, want ErrFolderForbidden", err)
	}

	// On darwin/windows (case-insensitive filesystem), uppercase ~/HOGMAN-HOSTS and ~/HOGMAN-HOSTS/nested must be blocked.
	if runtime.GOOS == "darwin" || runtime.GOOS == "windows" {
		for _, cand := range []string{"HOGMAN-HOSTS", "HOGMAN-HOSTS/nested"} {
			if got, err := ValidateShareFolder(homeDir, cand, configBase, sharesBase, hostsBase); !errors.Is(err, ErrFolderForbidden) {
				t.Errorf("ValidateShareFolder(%q) = (%q, %v), want ErrFolderForbidden", cand, got, err)
			}
		}
	}

	// Defense-in-depth: legacy hogman-shares directories are blocked even when
	// omitted from protectedDirs (at home root or nested under custom config dirs).
	nestedLegacy := filepath.Join(homeDir, "custom-xdg", "hogman-shares", "acme")
	if err := os.MkdirAll(nestedLegacy, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, cand := range []string{sharesBase, "hogman-shares", "custom-xdg/hogman-shares", "custom-xdg/hogman-shares/acme"} {
		if got, err := ValidateShareFolder(homeDir, cand, configBase, hostsBase); !errors.Is(err, ErrFolderForbidden) {
			t.Errorf("ValidateShareFolder(%q) without sharesBase in protectedDirs = (%q, %v), want ErrFolderForbidden", cand, got, err)
		}
	}
	listing, err := ListFolders(homeDir, "", configBase, hostsBase)
	if err != nil {
		t.Fatalf("ListFolders(home): %v", err)
	}
	for _, d := range listing.Dirs {
		if d.Name == "hogman-shares" {
			t.Fatal("ListFolders(home) leaked legacy hogman-shares directory")
		}
	}
	nestedListing, err := ListFolders(homeDir, "custom-xdg", configBase, hostsBase)
	if err != nil {
		t.Fatalf("ListFolders(custom-xdg): %v", err)
	}
	for _, d := range nestedListing.Dirs {
		if d.Name == "hogman-shares" {
			t.Fatal("ListFolders(custom-xdg) leaked nested legacy hogman-shares directory")
		}
	}
}
