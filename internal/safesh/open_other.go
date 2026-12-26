// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

//go:build !darwin

package safesh

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// openJudged opens real, a path realPath resolved, for writing without
// following a symbolic link in its last element or truncating. safesh's
// kernel guard is macOS only; this keeps the interpreter's own check
// honest elsewhere as far as the platform allows.
func openJudged(real string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(real, flag&^os.O_TRUNC|syscall.O_NOFOLLOW, perm)
}

// openedPath asks the kernel which file f holds, where it can say.
func openedPath(f *os.File, real string) (string, bool) {
	if within("/dev", real) || within("/proc", real) {
		return real, true
	}
	got, err := os.Readlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	if err != nil || !filepath.IsAbs(got) {
		return real, true // no /proc: the open without links is what there is
	}
	return got, true
}
