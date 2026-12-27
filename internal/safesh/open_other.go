// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

//go:build !darwin

package safesh

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// openJudged opens real, a path realPath resolved, for writing without
// following a symbolic link in its last element or truncating. safesh's
// kernel guard is macOS only; this keeps the interpreter's own check
// honest elsewhere as far as the platform allows.
func openJudged(real string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(real, flag&^os.O_TRUNC|syscall.O_NOFOLLOW, perm)
}

// openDirJudged opens the folder at real, a path realPath resolved,
// without following a symbolic link in its last element.
func openDirJudged(real string) (int, error) {
	return retry(func() (int, error) {
		return unix.Open(real, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	})
}

// openedPath asks the kernel which file f holds, where it can say.
func openedPath(f *os.File, real string) (string, bool) {
	if within("/dev", real) || within("/proc", real) {
		return real, true
	}
	return fdPath(f.Fd(), real)
}

// fdPath asks the kernel which file the descriptor holds. Without
// /proc it cannot be asked, and real, the path that was opened with no
// link followed, is what there is.
func fdPath(fd uintptr, real string) (string, bool) {
	got, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
	if err != nil || !filepath.IsAbs(got) {
		return real, true
	}
	return got, true
}

// mkfifoat makes a named pipe called name in the folder dir holds.
func mkfifoat(dir int, name string, mode uint32) error {
	return unix.Mkfifoat(dir, name, mode)
}
