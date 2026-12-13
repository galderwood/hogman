package console

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

const (
	// maxDirEntriesToRead bounds per-request os.File.ReadDir work so very large
	// directories cannot exhaust memory or CPU in the web console.
	maxDirEntriesToRead = 4096
	// maxFoldersReturned caps the number of subdirectory entries serialized in
	// a single GET /api/folders response.
	maxFoldersReturned = 1000
)

// ErrFolderForbidden indicates a folder path was denied by console sandbox policy
// (outside home directory, escaping symlink, hidden dot-directory, OS app-data
// directory, or Hogman state/config directory).
var ErrFolderForbidden = errors.New("folder access forbidden by console policy")

// ErrTooManyEntries indicates a directory exceeds the web folder picker's entry
// or subdirectory limit; ListFolders refuses with an explicit error rather than
// returning a silently truncated or partial listing.
var ErrTooManyEntries = errors.New("this folder has too many entries to browse in the web picker — share a subfolder or use 'hogman share' on the CLI")

// FolderEntry describes one child directory inside the folder picker.
type FolderEntry struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

// FolderListing is returned by GET /api/folders for picking a static folder to share.
type FolderListing struct {
	Root      string        `json:"root"`
	Path      string        `json:"path"`
	Parent    string        `json:"parent,omitempty"`
	Shortcuts []FolderEntry `json:"shortcuts"`
	Dirs      []FolderEntry `json:"dirs"`
	FileCount int           `json:"file_count"`
}

type resolvedProtectedDir struct {
	path          string
	info          os.FileInfo
	ancestorInfos []os.FileInfo // existing ancestors of path strictly inside realHome
}

func resolveProtectedDirs(realHome string, protectedDirs []string) []resolvedProtectedDir {
	out := make([]resolvedProtectedDir, 0, len(protectedDirs))
	for _, p := range protectedDirs {
		realP := resolvePathBestEffort(p)
		if realP == "" {
			continue
		}
		entry := resolvedProtectedDir{path: realP}
		if st, err := os.Stat(realP); err == nil {
			entry.info = st
		}
		if realHome != "" && withinRoot(realHome, realP) && !samePath(realHome, realP) {
			cur := filepath.Dir(realP)
			for cur != "" && !samePath(realHome, cur) && withinRoot(realHome, cur) {
				if st, err := os.Stat(cur); err == nil {
					entry.ancestorInfos = append(entry.ancestorInfos, st)
				}
				parent := filepath.Dir(cur)
				if parent == cur {
					break
				}
				cur = parent
			}
		}
		out = append(out, entry)
	}
	return out
}

// isBlockedHomeTopDir reports whether a top-level directory inside $HOME
// stores OS/application secrets (such as macOS ~/Library/Application Support/hogman
// or Windows ~/AppData) and must never be browsed or shared via the web console.
func isBlockedHomeTopDir(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "library", "appdata":
		return true
	default:
		return false
	}
}

// isBlockedSystemRoot reports whether absPath is or lies inside a sensitive
// Unix system root that must never be shared from the web console.
func isBlockedSystemRoot(absPath string) bool {
	clean := filepath.Clean(strings.TrimSpace(absPath))
	if clean == "" || clean == "/" || filepath.Dir(clean) == clean {
		return true
	}
	slash := filepath.ToSlash(clean)
	for _, root := range []string{"/etc", "/var", "/proc", "/sys", "/dev", "/root"} {
		if slash == root || strings.HasPrefix(slash, root+"/") {
			return true
		}
	}
	return false
}

func resolvePathBestEffort(p string) string {
	clean := filepath.Clean(strings.TrimSpace(p))
	if clean == "" || clean == "." {
		return ""
	}
	if realPath, err := filepath.EvalSymlinks(clean); err == nil {
		return filepath.Clean(realPath)
	}
	// Resolve deepest existing ancestor so macOS /var -> /private/var matches
	// even when the leaf directory has not been created yet.
	var tail []string
	cur := clean
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return clean
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
		if realPath, err := filepath.EvalSymlinks(cur); err == nil {
			parts := append([]string{filepath.Clean(realPath)}, tail...)
			return filepath.Join(parts...)
		}
	}
}

func openHomeRoot(homeDir string) (cleanHome, realHome string, root *os.Root, err error) {
	trimmed := strings.TrimSpace(homeDir)
	if trimmed == "" || strings.ContainsRune(trimmed, 0) {
		return "", "", nil, errors.New("cannot resolve home directory")
	}
	cleanHome = filepath.Clean(trimmed)
	realHome, err = filepath.EvalSymlinks(cleanHome)
	if err != nil {
		return "", "", nil, errors.New("cannot resolve home directory")
	}
	realHome = filepath.Clean(realHome)
	if realHome == "/" || filepath.Dir(realHome) == realHome {
		return "", "", nil, fmt.Errorf("%w: cannot use filesystem root as home directory", ErrFolderForbidden)
	}
	root, err = os.OpenRoot(realHome)
	if err != nil {
		return "", "", nil, fmt.Errorf("cannot open home directory: %w", err)
	}
	return cleanHome, realHome, root, nil
}

// relativeFromBase computes the relative path from base to cand, handling
// case-insensitive path prefixes on darwin and windows without breaking
// preservation of the child's path components.
func relativeFromBase(base, cand string) (string, bool) {
	if !withinRoot(base, cand) {
		return "", false
	}
	if samePath(base, cand) {
		return ".", true
	}
	if !isCaseInsensitiveOS(runtime.GOOS) {
		rel, err := filepath.Rel(base, cand)
		if err != nil {
			return "", false
		}
		return rel, true
	}
	cleanBase := filepath.Clean(base)
	cleanCand := filepath.Clean(cand)
	prefix := cleanBase
	if !strings.HasSuffix(prefix, string(filepath.Separator)) {
		prefix += string(filepath.Separator)
	}
	if len(cleanCand) < len(prefix) || !strings.EqualFold(cleanCand[:len(prefix)], prefix) {
		return "", false
	}
	return filepath.Clean(cleanCand[len(prefix):]), true
}

// toRelativeUnderHome converts rawPath (empty, relative, ~-prefixed, or absolute
// inside cleanHome/realHome) into a clean local relative path under realHome.
func toRelativeUnderHome(cleanHome, realHome, rawPath string) (string, error) {
	raw := strings.TrimSpace(rawPath)
	if strings.ContainsRune(raw, 0) {
		return "", fmt.Errorf("%w: invalid folder path", ErrFolderForbidden)
	}
	if raw == "" || raw == "~" || raw == "." {
		return ".", nil
	}
	if strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, `~\`) {
		raw = raw[2:]
		if strings.TrimSpace(raw) == "" {
			return ".", nil
		}
	}

	var rel string
	if filepath.IsAbs(raw) {
		cleanCand := filepath.Clean(raw)
		if r, ok := relativeFromBase(realHome, cleanCand); ok {
			rel = r
		} else if cleanHome != "" {
			if r, ok := relativeFromBase(cleanHome, cleanCand); ok {
				rel = r
			} else {
				if isBlockedSystemRoot(cleanCand) {
					return "", fmt.Errorf("%w: system directories cannot be accessed or shared from the web console", ErrFolderForbidden)
				}
				return "", fmt.Errorf("%w: folder outside home directory", ErrFolderForbidden)
			}
		} else {
			if isBlockedSystemRoot(cleanCand) {
				return "", fmt.Errorf("%w: system directories cannot be accessed or shared from the web console", ErrFolderForbidden)
			}
			return "", fmt.Errorf("%w: folder outside home directory", ErrFolderForbidden)
		}
	} else {
		if strings.ContainsRune(raw, '\\') && filepath.Separator != '\\' {
			return "", fmt.Errorf("%w: invalid folder path", ErrFolderForbidden)
		}
		rel = filepath.Clean(raw)
	}

	if rel == "." {
		return ".", nil
	}
	if !filepath.IsLocal(rel) {
		return "", fmt.Errorf("%w: folder outside home directory", ErrFolderForbidden)
	}
	return rel, nil
}

func checkBlockedRelSegments(rel string) error {
	if rel == "." || rel == "" {
		return nil
	}
	if !filepath.IsLocal(rel) {
		return fmt.Errorf("%w: folder outside home directory", ErrFolderForbidden)
	}
	segs := strings.Split(rel, string(filepath.Separator))
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("%w: invalid folder path", ErrFolderForbidden)
		}
		if strings.HasPrefix(seg, ".") {
			return fmt.Errorf("%w: hidden folders (starting with '.') cannot be accessed or shared from the web console", ErrFolderForbidden)
		}
		if strings.EqualFold(seg, "hogman-shares") {
			return fmt.Errorf("%w: Hogman configuration and key directories cannot be accessed or shared from the web console", ErrFolderForbidden)
		}
	}
	if len(segs) > 0 && isBlockedHomeTopDir(segs[0]) {
		return fmt.Errorf("%w: sensitive application data folders (such as ~/Library or ~/AppData) cannot be accessed or shared from the web console", ErrFolderForbidden)
	}
	return nil
}

func checkProtectedDirsResolved(realHome, realCand string, candInfo os.FileInfo, protected []resolvedProtectedDir, walkAncestors bool) error {
	if len(protected) == 0 {
		return nil
	}
	for _, p := range protected {
		if withinRoot(p.path, realCand) || withinRoot(realCand, p.path) {
			return fmt.Errorf("%w: Hogman configuration and key directories cannot be accessed or shared from the web console", ErrFolderForbidden)
		}
		if candInfo != nil {
			if p.info != nil && os.SameFile(candInfo, p.info) {
				return fmt.Errorf("%w: Hogman configuration and key directories cannot be accessed or shared from the web console", ErrFolderForbidden)
			}
			for _, ancInfo := range p.ancestorInfos {
				if os.SameFile(candInfo, ancInfo) {
					return fmt.Errorf("%w: Hogman configuration and key directories cannot be accessed or shared from the web console", ErrFolderForbidden)
				}
			}
		}
	}

	// Walk existing ancestors of realCand up to (not including) realHome and check
	// os.SameFile against pre-stat'd protectedDirs so case variants or filesystem
	// aliases (e.g. ~/HOGMAN-HOSTS/sub on a case-insensitive volume) fail closed.
	if walkAncestors {
		hasExistingProtected := false
		for _, p := range protected {
			if p.info != nil {
				hasExistingProtected = true
				break
			}
		}
		if hasExistingProtected {
			cur := realCand
			for cur != "" && !samePath(realHome, cur) && withinRoot(realHome, cur) {
				var curInfo os.FileInfo
				if cur == realCand && candInfo != nil {
					curInfo = candInfo
				} else if st, err := os.Stat(cur); err == nil {
					curInfo = st
				}
				if curInfo != nil {
					for _, p := range protected {
						if p.info != nil && os.SameFile(curInfo, p.info) {
							return fmt.Errorf("%w: Hogman configuration and key directories cannot be accessed or shared from the web console", ErrFolderForbidden)
						}
					}
				}
				parent := filepath.Dir(cur)
				if parent == cur {
					break
				}
				cur = parent
			}
		}
	}
	return nil
}

func checkBlockedUnderHomeResolved(realHome, realCand string, candInfo os.FileInfo, protected []resolvedProtectedDir, walkAncestors bool) error {
	if !withinRoot(realHome, realCand) {
		return fmt.Errorf("%w: folder outside home directory", ErrFolderForbidden)
	}
	if !samePath(realHome, realCand) {
		rel, ok := relativeFromBase(realHome, realCand)
		if !ok {
			return fmt.Errorf("%w: invalid folder path", ErrFolderForbidden)
		}
		if err := checkBlockedRelSegments(rel); err != nil {
			return err
		}
		if err := checkProtectedDirsResolved(realHome, realCand, candInfo, protected, walkAncestors); err != nil {
			return err
		}
	}
	return nil
}

// resolveConfinedDir opens rel strictly inside root (os.OpenRoot(realHome)),
// confirming it is an existing directory, refusing any escaping symlink at the
// OS root boundary, and additionally verifying that intra-home symlinks or
// case-insensitive aliases do not redirect into hidden, app-data, or protected
// Hogman directories.
func resolveConfinedDir(root *os.Root, realHome, rel string, protected []resolvedProtectedDir, allowRoot bool) (f *os.File, resolvedRel string, resolvedAbs string, err error) {
	if rel != "." {
		if err := checkBlockedRelSegments(rel); err != nil {
			return nil, "", "", err
		}
	}

	opened, err := root.Open(rel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, "", "", errors.New("folder not found")
		}
		return nil, "", "", fmt.Errorf("%w: folder cannot be accessed inside home directory", ErrFolderForbidden)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = opened.Close()
		}
	}()

	st, err := opened.Stat()
	if err != nil || !st.IsDir() {
		return nil, "", "", errors.New("path is not a directory")
	}

	joined := realHome
	if rel != "." {
		joined = filepath.Join(realHome, rel)
	}
	resolved, err := filepath.EvalSymlinks(joined)
	if err != nil {
		return nil, "", "", fmt.Errorf("%w: folder cannot be resolved inside home directory", ErrFolderForbidden)
	}
	resolved = filepath.Clean(resolved)
	if !withinRoot(realHome, resolved) {
		return nil, "", "", fmt.Errorf("%w: folder escapes home directory", ErrFolderForbidden)
	}

	resRel, ok := relativeFromBase(realHome, resolved)
	if !ok || !filepath.IsLocal(resRel) {
		return nil, "", "", fmt.Errorf("%w: folder escapes home directory", ErrFolderForbidden)
	}
	if resRel == "." {
		if !allowRoot {
			return nil, "", "", fmt.Errorf("%w: cannot share your entire home directory from the web console; pick a specific subfolder", ErrFolderForbidden)
		}
	} else {
		if err := checkBlockedUnderHomeResolved(realHome, resolved, st, protected, true); err != nil {
			return nil, "", "", err
		}
		if err := checkBlockedUnderHomeResolved(realHome, joined, st, protected, true); err != nil {
			return nil, "", "", err
		}
	}

	// Confirm the resolved relative path inside os.Root refers to the exact same
	// directory inode that os.Root opened (defeating symlink swap races).
	resStat, err := root.Stat(resRel)
	if err != nil || !resStat.IsDir() || !os.SameFile(st, resStat) {
		return nil, "", "", fmt.Errorf("%w: folder changed or escaped home directory", ErrFolderForbidden)
	}

	cleanup = false
	return opened, resRel, resolved, nil
}

// ValidateShareFolder verifies through os.OpenRoot(realHome) that rawPath
// resolves to an existing directory strictly inside homeDir, is not homeDir
// itself, does not escape via symlinks, does not enter hidden (dot), legacy
// hogman-shares, or OS application-data directories (~/Library, ~/AppData),
// and does not overlap any protectedDirs (such as Hogman's own ConfigBase or
// HostsBase).
func ValidateShareFolder(homeDir, rawPath string, protectedDirs ...string) (string, error) {
	cand := strings.TrimSpace(rawPath)
	if cand == "" {
		return "", errors.New("folder path is required")
	}

	cleanHome, realHome, root, err := openHomeRoot(homeDir)
	if err != nil {
		return "", err
	}
	defer root.Close()

	rel, err := toRelativeUnderHome(cleanHome, realHome, cand)
	if err != nil {
		return "", err
	}
	if rel == "." {
		return "", fmt.Errorf("%w: cannot share your entire home directory from the web console; pick a specific subfolder", ErrFolderForbidden)
	}

	resolvedProtected := resolveProtectedDirs(realHome, protectedDirs)
	f, _, resolvedAbs, err := resolveConfinedDir(root, realHome, rel, resolvedProtected, false)
	if err != nil {
		return "", err
	}
	_ = f.Close()
	return resolvedAbs, nil
}

// ListFolders lists visible subdirectories of reqPath strictly within rootDir
// (typically the current user's home directory), confined through os.OpenRoot.
// Never reads file contents, bounds directory reads (maxDirEntriesToRead) and
// returned folders (maxFoldersReturned), pre-resolves protectedDirs once, and
// blocks traversal, symlink escapes, hidden folders, sensitive app-data dirs,
// and protected Hogman state directories.
func ListFolders(rootDir, reqPath string, protectedDirs ...string) (FolderListing, error) {
	cleanHome, realRoot, root, err := openHomeRoot(rootDir)
	if err != nil {
		return FolderListing{}, err
	}
	defer root.Close()

	rel, err := toRelativeUnderHome(cleanHome, realRoot, reqPath)
	if err != nil {
		return FolderListing{}, err
	}

	resolvedProtected := resolveProtectedDirs(realRoot, protectedDirs)
	dirFile, resolvedRel, target, err := resolveConfinedDir(root, realRoot, rel, resolvedProtected, true)
	if err != nil {
		return FolderListing{}, err
	}
	defer dirFile.Close()

	entries, err := dirFile.ReadDir(maxDirEntriesToRead + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return FolderListing{}, err
	}
	if len(entries) > maxDirEntriesToRead {
		return FolderListing{}, ErrTooManyEntries
	}

	dirs := make([]FolderEntry, 0, min(len(entries), maxFoldersReturned))
	fileCount := 0
	for _, e := range entries {
		name := e.Name()
		if name == "" || strings.HasPrefix(name, ".") {
			continue
		}
		childRel := name
		if resolvedRel != "." {
			childRel = filepath.Join(resolvedRel, name)
		}
		childFull := filepath.Join(realRoot, childRel)

		if e.IsDir() {
			info, _ := e.Info()
			if checkBlockedUnderHomeResolved(realRoot, childFull, info, resolvedProtected, false) != nil {
				continue
			}
			if len(dirs) >= maxFoldersReturned {
				return FolderListing{}, ErrTooManyEntries
			}
			dirs = append(dirs, FolderEntry{Name: name, Path: childFull})
			continue
		}
		// Inspect symlinks strictly through os.Root so escaping symlinks fail closed
		// at the OS root boundary; also deny intra-home symlinks into blocked dirs.
		if e.Type()&os.ModeSymlink != 0 {
			cst, serr := root.Stat(childRel)
			if serr != nil {
				continue
			}
			resolved, rerr := filepath.EvalSymlinks(childFull)
			if rerr != nil {
				continue
			}
			resolved = filepath.Clean(resolved)
			if samePath(realRoot, resolved) || !withinRoot(realRoot, resolved) {
				continue
			}
			if checkBlockedUnderHomeResolved(realRoot, resolved, cst, resolvedProtected, true) != nil {
				continue
			}
			if cst.IsDir() {
				if len(dirs) >= maxFoldersReturned {
					return FolderListing{}, ErrTooManyEntries
				}
				dirs = append(dirs, FolderEntry{Name: name, Path: resolved})
				continue
			}
			fileCount++
			continue
		}
		fileCount++
	}
	sort.Slice(dirs, func(i, j int) bool {
		return strings.ToLower(dirs[i].Name) < strings.ToLower(dirs[j].Name)
	})

	parent := ""
	if !samePath(realRoot, target) {
		p := filepath.Dir(target)
		if withinRoot(realRoot, p) {
			parent = p
		}
	}

	shortcuts := []FolderEntry{{Name: "Home", Path: realRoot}}
	for _, sub := range []string{"Desktop", "Documents", "Downloads", "Pictures", "Photos", "Sites"} {
		info, serr := root.Stat(sub)
		if serr != nil || !info.IsDir() {
			continue
		}
		cand := filepath.Join(realRoot, sub)
		resolvedSub, rerr := filepath.EvalSymlinks(cand)
		if rerr != nil {
			continue
		}
		resolvedSub = filepath.Clean(resolvedSub)
		if samePath(realRoot, resolvedSub) || !withinRoot(realRoot, resolvedSub) {
			continue
		}
		if checkBlockedUnderHomeResolved(realRoot, resolvedSub, info, resolvedProtected, true) != nil {
			continue
		}
		shortcuts = append(shortcuts, FolderEntry{Name: sub, Path: resolvedSub})
	}

	return FolderListing{
		Root:      realRoot,
		Path:      target,
		Parent:    parent,
		Shortcuts: shortcuts,
		Dirs:      dirs,
		FileCount: fileCount,
	}, nil
}

func isCaseInsensitiveOS(goos string) bool {
	return goos == "darwin" || goos == "windows"
}

func samePath(a, b string) bool {
	return samePathForGOOS(runtime.GOOS, a, b)
}

func samePathForGOOS(goos, a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if isCaseInsensitiveOS(goos) {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func withinRoot(root, cand string) bool {
	return withinRootForGOOS(runtime.GOOS, root, cand)
}

func withinRootForGOOS(goos, root, cand string) bool {
	r := filepath.Clean(root)
	c := filepath.Clean(cand)
	if isCaseInsensitiveOS(goos) {
		r = strings.ToLower(r)
		c = strings.ToLower(c)
	} else {
		// Go's filepath.Rel compares path components case-insensitively on Windows;
		// enforce exact-case prefix match when emulating a case-sensitive OS.
		if c != r {
			prefix := r
			if !strings.HasSuffix(prefix, string(filepath.Separator)) {
				prefix += string(filepath.Separator)
			}
			if !strings.HasPrefix(c, prefix) {
				return false
			}
		}
	}
	rel, err := filepath.Rel(r, c)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
