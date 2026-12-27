// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

import (
	"bytes"
	"io"
	"os"
)

// The kernel tells safesh nothing about a write it denied: no log line,
// no report. The one sign of it is what the program says. So the note
// about the write guard follows a failed program only when the program
// itself wrote "Operation not permitted" to a file safesh can read back.
// A pipeline that closed early (status 141), a failed test and a missing
// pattern say no such thing and get no note. Neither does output that
// went into a pipe or to /dev/null, where there is nothing to read back;
// the program's own message is then all there is.

// refusedText is what the kernel's EPERM reads as, in any case.
var refusedText = []byte("operation not permitted")

// outputMarks remembers where a program's output files ended before it
// started.
type outputMarks []struct {
	file *os.File
	from int64
}

// markOutput marks each of streams that is a regular file.
func markOutput(streams ...io.Writer) outputMarks {
	var marks outputMarks
	for _, w := range streams {
		f, ok := w.(*os.File)
		if !ok || len(marks) > 0 && marks[0].file == f {
			continue
		}
		info, err := f.Stat()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		marks = append(marks, struct {
			file *os.File
			from int64
		}{f, info.Size()})
	}
	return marks
}

// sayRefused reports whether anything added since the marks says the
// kernel refused something. Only the last 64 KiB of the addition is read.
func (marks outputMarks) sayRefused() bool {
	const most = 64 << 10
	for _, m := range marks {
		info, err := m.file.Stat()
		if err != nil {
			continue
		}
		size := info.Size()
		from := m.from
		if size < from {
			from = 0 // truncated meanwhile
		}
		from = max(from, size-most)
		if size == from {
			continue
		}
		// The descriptor is write-only, so the file is opened again, by
		// the path the kernel gives it, and checked to be the same file.
		path, ok := fdPath(m.file.Fd(), m.file.Name())
		if !ok {
			continue
		}
		read, err := os.Open(path)
		if err != nil {
			continue
		}
		added := make([]byte, size-from)
		n := 0
		if again, err := read.Stat(); err == nil && os.SameFile(info, again) {
			n, _ = read.ReadAt(added, from)
		}
		read.Close()
		if bytes.Contains(bytes.ToLower(added[:n]), refusedText) {
			return true
		}
	}
	return false
}
