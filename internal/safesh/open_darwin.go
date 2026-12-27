// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

import (
	"os"
	"runtime"
	"syscall"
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

// openDirJudged opens the folder at real, a path realPath resolved,
// with no symbolic link followed anywhere in it.
func openDirJudged(real string) (int, error) {
	return retry(func() (int, error) {
		return unix.Open(real, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW_ANY, 0)
	})
}

// openedPath asks the kernel which file f holds (F_GETPATH). A device
// (/dev/null, a terminal, /dev/fd/N) has no path worth asking for: real
// is under /dev, which is not a place files are kept, and is returned.
func openedPath(f *os.File, real string) (string, bool) {
	if within("/dev", real) {
		return real, true
	}
	return fdPath(f.Fd(), real)
}

// fdPath asks the kernel which file the descriptor holds. The second
// argument is only what a platform that cannot ask falls back on.
//
// The kernel writes the answer through an address handed over as a
// plain number, which hides it from the garbage collector. The buffer
// is therefore on the heap and pinned for the call: a buffer on the
// stack could move while the number still pointed at where it was.
func fdPath(fd uintptr, _ string) (string, bool) {
	buf := new([unix.PathMax]byte)
	var pin runtime.Pinner
	pin.Pin(buf)
	defer pin.Unpin()
	if _, err := unix.FcntlInt(fd, unix.F_GETPATH, int(uintptr(unsafe.Pointer(buf)))); err != nil {
		return "", false
	}
	return unix.ByteSliceToString(buf[:]), true
}

// sysMkfifoat is mkfifoat(2), in macOS since 13; golang.org/x/sys does
// not wrap it for this system.
const sysMkfifoat = 553

// mkfifoat makes a named pipe called name in the folder dir holds. The
// name is never looked up through a path, so the pipe lands in that
// folder wherever the folder has been moved to.
func mkfifoat(dir int, name string, mode uint32) error {
	p, err := unix.BytePtrFromString(name)
	if err != nil {
		return err
	}
	_, _, errno := syscall.Syscall(sysMkfifoat, uintptr(dir), uintptr(unsafe.Pointer(p)), uintptr(mode))
	runtime.KeepAlive(p)
	if errno != 0 {
		return errno
	}
	return nil
}
