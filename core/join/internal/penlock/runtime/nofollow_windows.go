//go:build windows

package runtime

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// OpenRegularNoFollow verifies path is a regular non-symlink file, opens it
// read-only, and confirms via fstat + os.SameFile that it did not change.
func OpenRegularNoFollow(path string) (*os.File, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("penlock/runtime: refusing symlink %s", filepath.Base(path))
	}
	if !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("penlock/runtime: refusing non-regular %s", filepath.Base(path))
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	ffi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !ffi.Mode().IsRegular() || !os.SameFile(lfi, ffi) {
		_ = f.Close()
		return nil, fmt.Errorf("penlock/runtime: %s changed during open", filepath.Base(path))
	}
	return f, nil
}

// ReadRegularFileNoFollow opens path without following symlinks, verifies it is
// a regular file, and reads at most maxBytes bytes (failing closed if larger).
func ReadRegularFileNoFollow(path string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		return nil, errors.New("penlock/runtime: maxBytes must be > 0")
	}
	f, err := OpenRegularNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		clear(data)
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		clear(data)
		return nil, fmt.Errorf("penlock/runtime: %s exceeds max size (%d bytes)", filepath.Base(path), maxBytes)
	}
	return data, nil
}

// CheckRegularNoFollow reports whether path exists as a regular non-symlink
// file, failing closed on symlinks, non-regular files, or stat errors.
func CheckRegularNoFollow(path string) (bool, error) {
	lfi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return false, fmt.Errorf("penlock/runtime: refusing symlink %s", filepath.Base(path))
	}
	if !lfi.Mode().IsRegular() {
		return false, fmt.Errorf("penlock/runtime: refusing non-regular %s", filepath.Base(path))
	}
	return true, nil
}
