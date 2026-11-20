// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package context

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A FIFO named like an allowlisted file must not block the reader.
func TestReadRepoFileRejectsFIFO(t *testing.T) {
	root := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(root, "go.mod"), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := ReadRepoFile(root, "go.mod")
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("want a non-regular-file error, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reading a FIFO named go.mod blocked")
	}
}

// After resolution has approved a path, the file there may be replaced
// by a symlink before the open. The open follows it (inside the root),
// so the read must notice that the file it holds is not the one at the
// resolved path.
func TestReadResolvedRefusesSymlinkSwappedInAfterResolution(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("private data"), 0o600); err != nil {
		t.Fatal(err)
	}
	// State after the swap: go.mod, already resolved as a plain file, is
	// now a symlink to a file that is not on the allowlist.
	if err := os.Symlink("secret.txt", filepath.Join(dir, "go.mod")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if data, err := readResolved(root, "go.mod"); err == nil {
		t.Fatalf("read through a swapped-in symlink: %q", data)
	}
}

// The same for a directory component: .doit swapped for a symlink to
// another directory inside the root.
func TestReadResolvedRefusesDirectorySwappedInAfterResolution(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "other"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "other", "config.yaml"), []byte("not the project config"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("other", filepath.Join(dir, ".doit")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if data, err := readResolved(root, filepath.Join(".doit", "config.yaml")); err == nil {
		t.Fatalf("read through a swapped-in directory symlink: %q", data)
	}
}
