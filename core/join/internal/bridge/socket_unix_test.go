//go:build !windows

package bridge

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestListenPrivateUnixSocketAndParentChecks(t *testing.T) {
	// Use /tmp to stay well within macOS 104-byte sun_path limit.
	base, err := os.MkdirTemp("/tmp", "hbtest-*")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(base)

	// 1. Atomic private listen creates 0600 socket, leaves no temp staging dir,
	//    and accepts connections.
	sockPath := filepath.Join(base, "app.sock")
	ln, err := ListenPrivateUnixSocket(sockPath)
	if err != nil {
		t.Fatalf("ListenPrivateUnixSocket: %v", err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(sockPath)
	}()

	fi, err := os.Lstat(sockPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode = %04o, want 0600", fi.Mode().Perm())
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "app.sock" {
		t.Fatalf("leftover staging entries in %s: %v", base, entries)
	}
	if err := VerifyUnixSocketNoSymlink(sockPath); err != nil {
		t.Fatalf("VerifyUnixSocketNoSymlink(valid): %v", err)
	}

	done := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.Close()
		}
		done <- err
	}()
	conn, err := net.DialTimeout("unix", sockPath, 2*time.Second)
	if err != nil {
		t.Fatalf("dial renamed unix socket: %v", err)
	}
	_ = conn.Close()
	if err := <-done; err != nil {
		t.Fatalf("accept on renamed unix socket: %v", err)
	}

	// 2. Refuse to overwrite a regular file at sockPath.
	regFile := filepath.Join(base, "regular.sock")
	if err := os.WriteFile(regFile, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ListenPrivateUnixSocket(regFile); err == nil {
		t.Fatal("ListenPrivateUnixSocket overwrote a regular file, want refusal")
	}

	// 3. Reject untrusted ancestor symlink (symlink above parent).
	realSub := filepath.Join(base, "real", "nested")
	if err := os.MkdirAll(realSub, 0o700); err != nil {
		t.Fatal(err)
	}
	symAnc := filepath.Join(base, "sym-anc")
	if err := os.Symlink(filepath.Join(base, "real"), symAnc); err != nil {
		t.Fatal(err)
	}
	if err := VerifyUnixSocketParent(filepath.Join(symAnc, "nested")); err == nil {
		t.Fatal("VerifyUnixSocketParent accepted untrusted ancestor symlink")
	}
	if err := VerifyUnixSocketNoSymlink(filepath.Join(symAnc, "nested", "app.sock")); err == nil {
		t.Fatal("VerifyUnixSocketNoSymlink accepted untrusted ancestor symlink")
	}

	// 4. Reject group- or world-writable parent directory.
	wideDir := filepath.Join(base, "wide")
	if err := os.Mkdir(wideDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(wideDir, 0o777); err != nil {
		t.Fatal(err)
	}
	if err := VerifyUnixSocketParent(wideDir); err == nil {
		t.Fatal("VerifyUnixSocketParent accepted 0777 parent directory")
	}

	// 5. Reject a private 0700 parent nested beneath a group- or world-writable
	// non-root/non-sticky ancestor directory.
	nestedUnderWide := filepath.Join(wideDir, "private")
	if err := os.Mkdir(nestedUnderWide, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := VerifyUnixSocketParent(nestedUnderWide); err == nil {
		t.Fatal("VerifyUnixSocketParent accepted private dir under 0777 ancestor")
	}
	if err := VerifyUnixSocketNoSymlink(filepath.Join(nestedUnderWide, "app.sock")); err == nil {
		t.Fatal("VerifyUnixSocketNoSymlink accepted socket under 0777 ancestor")
	}

	// 6. HGA-026: Reject a real socket whose direct parent directory is group-
	// or world-writable (0770 / 0777).
	for _, tc := range []struct {
		name string
		mode os.FileMode
	}{
		{"group_writable_0770", 0o770},
		{"world_writable_0777", 0o777},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(base, tc.name)
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			sp := filepath.Join(dir, "s.sock")
			sln, err := net.Listen("unix", sp)
			if err != nil {
				t.Fatal(err)
			}
			defer sln.Close()
			if err := os.Chmod(dir, tc.mode); err != nil {
				t.Fatal(err)
			}
			defer func() { _ = os.Chmod(dir, 0o700) }()
			if err := VerifyUnixSocketNoSymlink(sp); err == nil {
				t.Fatalf("VerifyUnixSocketNoSymlink accepted socket in %04o direct parent", tc.mode)
			}
		})
	}
}
