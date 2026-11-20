// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package filelock

import (
	"os"

	"golang.org/x/sys/windows"
)

// Exclusive obtains an advisory lock that is released when f is closed.
func Exclusive(f *os.File) error {
	var offset windows.Overlapped
	// The first byte is the lock range shared by all users of this helper.
	return windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &offset)
}
