// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

import (
	"io"
	"os"
	"slices"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// A file opened for writing stays open after the policy that allowed it
// has gone, and much of what a shell writes through it goes by no command
// that could be judged: (( )) and declare -p, a trace, an expansion's or
// a sum's error, time, a select menu. So the files held open are judged
// by the clock as well as before each command: whenever a grant has run
// out or an owner's file has changed, and the line is stopped there.

// judgeEvery is how often the held files are judged while nothing else
// asks for it.
const judgeEvery = 100 * time.Millisecond

type fileID struct{ dev, ino uint64 }

// holding is a regular file this shell has for writing: one it opened,
// or one that the shell which started it opened and handed down.
type holding struct {
	f    *os.File
	id   fileID
	path string // the path that was judged
	// under is the policy that last allowed path; nil before the first
	// judgement. Changed only by the holder of shell.judging.
	under *Policy
}

func identify(f *os.File) (id fileID, regular, ok bool) {
	raw, err := f.SyscallConn()
	if err != nil {
		return
	}
	// Control, not Fd: the file may be closed by another goroutine.
	raw.Control(func(fd uintptr) {
		var st unix.Stat_t
		if unix.Fstat(int(fd), &st) == nil {
			id, regular, ok = fileID{uint64(st.Dev), uint64(st.Ino)}, st.Mode&unix.S_IFMT == unix.S_IFREG, true
		}
	})
	return
}

// open reports whether the file is still held: not closed, and not
// pointed at something else.
func (h *holding) open() bool {
	raw, err := h.f.SyscallConn()
	if err != nil {
		return false
	}
	open := false
	err = raw.Control(func(fd uintptr) {
		var st unix.Stat_t
		// An open descriptor that cannot say what it holds is judged.
		open = unix.Fstat(int(fd), &st) != nil || fileID{uint64(st.Dev), uint64(st.Ino)} == h.id
	})
	return err == nil && open
}

// hold records a file held for writing, under the path judged and the
// policy that allowed it.
func (s *shell) hold(f *os.File, path string, under *Policy) {
	id, regular, ok := identify(f)
	if s.o.Watch == nil || !ok || !regular {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Closed ones are dropped each time the list doubles, so that a loop
	// that opens a file each time round does not grow it without end.
	if len(s.held) >= s.pruneAt {
		s.held = slices.DeleteFunc(s.held, func(h *holding) bool { return !h.open() })
		s.pruneAt = max(8, 2*len(s.held))
	}
	s.held = append(s.held, &holding{f: f, id: id, path: path, under: under})
}

// heldPath is the judged path of the file w writes to, or "" when w is
// not a file this shell holds.
func (s *shell) heldPath(w io.Writer) string {
	f, ok := w.(*os.File)
	if !ok {
		return ""
	}
	id, regular, ok := identify(f)
	if !ok || !regular {
		return ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range slices.Backward(s.held) {
		if h.id == id {
			return h.path
		}
	}
	return ""
}

// judgeHeld judges by the policy in force now every file held open that
// it has not allowed yet. It reports false once one has been refused,
// which ends the line. It costs nothing until a file has been held.
func (s *shell) judgeHeld(dir string) bool {
	if s.o.Watch == nil {
		return true
	}
	s.judging.Lock()
	defer s.judging.Unlock()
	if s.lost {
		return false
	}
	s.mu.Lock()
	n := len(s.held)
	s.mu.Unlock()
	if n == 0 {
		return true
	}
	pol, err := s.o.Watch.Current()
	var due []*holding
	s.mu.Lock()
	s.held = slices.DeleteFunc(s.held, func(h *holding) bool {
		if err == nil && h.under == pol {
			return false
		}
		if !h.open() {
			return true
		}
		due = append(due, h)
		return false
	})
	s.mu.Unlock()
	if len(due) == 0 {
		return true
	}
	if err != nil {
		for _, h := range due {
			silence(h.f)
		}
		s.lost = true
		s.unusable(dir, err)
		return false
	}
	var refused *Refusal
	for _, h := range due {
		r := pol.CheckWrite(h.path)
		if r == nil {
			h.under = pol
			continue
		}
		silence(h.f)
		if refused == nil {
			refused = r
		}
	}
	if refused == nil {
		return true
	}
	s.lost = true
	s.refuse(dir, refused, "write through an open redirection to "+refused.Path, nil)
	return false
}

// silence points f's descriptor at nothing, so that whatever the shell
// still has to write before it notices it was stopped goes nowhere. A
// program that was given the file keeps its own descriptor; it is
// stopped with the line.
func silence(f *os.File) {
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		return
	}
	defer null.Close()
	raw, err := f.SyscallConn()
	if err != nil {
		return
	}
	raw.Control(func(fd uintptr) {
		if unix.Dup2(int(null.Fd()), int(fd)) == nil && fd > 2 {
			unix.CloseOnExec(int(fd))
		}
	})
}

// keepJudging judges the held files as time passes, until end is called.
func (s *shell) keepJudging() (end func()) {
	if s.o.Watch == nil {
		return func() {}
	}
	done, ended := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(ended)
		tick := time.NewTicker(judgeEvery)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				s.judgeHeld(s.o.Dir)
			}
		}
	}()
	return sync.OnceFunc(func() {
		close(done)
		<-ended
	})
}
