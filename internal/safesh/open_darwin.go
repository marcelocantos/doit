// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

import (
	"os"
	"runtime"
	"unsafe"

	"golang.org/x/sys/unix"
)

// openJudged opens real, a path realPath resolved, for writing. No
// symbolic link anywhere in it is followed (O_NOFOLLOW_ANY): if one has
// appeared since the path was judged, the open fails. Nothing is
// truncated here; the caller does that once it knows what was opened.
func openJudged(real string, flag int, perm os.FileMode) (*os.File, error) {
	return os.OpenFile(real, flag&^os.O_TRUNC|unix.O_NOFOLLOW_ANY, perm)
}

// openedPath asks the kernel which file f holds (F_GETPATH). A device
// (/dev/null, a terminal, /dev/fd/N) has no path worth asking for: real
// is under /dev, which is not a place files are kept, and is returned.
func openedPath(f *os.File, real string) (string, bool) {
	if within("/dev", real) {
		return real, true
	}
	buf := make([]byte, unix.PathMax)
	_, err := unix.FcntlInt(f.Fd(), unix.F_GETPATH, int(uintptr(unsafe.Pointer(&buf[0]))))
	runtime.KeepAlive(buf)
	if err != nil {
		return "", false
	}
	return unix.ByteSliceToString(buf), true
}
