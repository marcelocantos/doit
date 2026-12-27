// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

import (
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/unix"
	"mvdan.cc/sh/v3/syntax"
)

// Where bash forks, the interpreter starts a goroutine: a background
// job, and the commands inside <(…) and >(…). A process that ends takes
// its goroutines with it, so whatever they had still to do is lost,
// silently: `{ make; touch done; } &` never touches, `> >(sort >out)`
// leaves out empty, and even `touch x &` may not start its program.
//
// So Run returns only when all of it has finished. bash, though, gives a
// line's status without waiting for what the line left running, and an
// agent's `server &` must not hold the line for the life of the server.
// A caller that can stay behind sets Options.LineDone: it is told the
// status when the line has ended, and Run then carries on until the rest
// is done (cmd/safesh runs a line in a second process for this).

const (
	// jobGrace is how long a line's status waits for its background
	// work. Jobs that end at once, a refused write among them, are part
	// of the status; a server is not.
	jobGrace = 100 * time.Millisecond
	// writerWait is how long it waits for a >(…), whose output is the
	// line's own. One whose input a background job still holds open
	// never ends.
	writerWait = 10 * time.Second
	// strandedAfter is how long the open of a substitution's pipe may
	// still be pending after it was released, before the pipe is taken to
	// be out of reach.
	strandedAfter = time.Second
)

// strand gives up on a substitution whose pipe can no longer be reached.
// Its goroutine would be waited for without end, so nothing left running
// is waited for after this, and the line fails.
func (s *shell) strand(path string) {
	s.strandOnce.Do(func() {
		s.broken.Store(true)
		fmt.Fprintf(s.o.Stderr, "safesh: the pipe of a process substitution, %s, was moved or replaced while it was being opened, so the commands in it did not run.\n", path)
		close(s.stranded)
	})
}

// settle waits, after the line has ended, for what its status and output
// depend on. background closes when nothing is left running.
func (s *shell) settle(background <-chan struct{}) {
	start := time.Now()
	tick := time.NewTicker(2 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-background:
			return
		case <-s.stranded:
			return
		case <-tick.C:
		}
		since, writing := time.Since(start), s.writers.Load() > 0
		if !writing && since >= jobGrace {
			return
		}
		if since >= writerWait {
			io.WriteString(s.o.Stderr, "safesh: note: a >(…) of this command line is still running, so its output may not be complete yet. It carries on by itself.\n")
			return
		}
	}
}

// scan reads, before anything runs, what the line's asynchronous parts
// need to be known. It returns the first coprocess, if any.
func (s *shell) scan(file *syntax.File) (coproc *syntax.CoprocClause) {
	s.detachedSubst = map[syntax.Pos]bool{}
	s.quiet = true
	syntax.Walk(file, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.CoprocClause:
			if coproc == nil {
				coproc = n
			}
		case *syntax.ProcSubst:
			s.quiet = false
		case *syntax.CallExpr:
			// Code the text does not show may leave anything running.
			if len(n.Args) > 0 {
				switch n.Args[0].Lit() {
				case "", "eval", "source", ".", "trap", "exec":
					s.quiet = false
				}
			}
		case *syntax.Stmt:
			if !n.Background {
				break
			}
			if !letsGo(n, false, false) {
				s.quiet = false
			}
			// A >(…) inside a background job is the job's, not the line's.
			syntax.Walk(n, func(m syntax.Node) bool {
				if p, ok := m.(*syntax.ProcSubst); ok {
					s.detachedSubst[p.OpPos] = true
				}
				return true
			})
		}
		return true
	})
	return coproc
}

// letsGo reports whether st, run in the background, points both its
// output streams away from the shell's own, as bash judges it: by the
// statement's own redirections, or those of each part of a pipeline.
// out and errs say which stream already points away.
func letsGo(st *syntax.Stmt, out, errs bool) bool {
	for _, rd := range st.Redirs {
		stream := &out
		if rd.N != nil {
			switch rd.N.Value {
			case "1":
			case "2":
				stream = &errs
			default:
				continue
			}
		}
		switch rd.Op {
		case syntax.RdrOut, syntax.AppOut, syntax.RdrClob:
			*stream = true
		case syntax.RdrAll, syntax.AppAll:
			out, errs = true, true
		case syntax.DplOut:
			switch rd.Word.Lit() {
			case "1":
				*stream = out
			case "2":
				*stream = errs
			case "-":
				*stream = true
			}
		}
	}
	if out && errs {
		return true
	}
	if pipe, ok := st.Cmd.(*syntax.BinaryCmd); ok {
		switch pipe.Op {
		case syntax.Pipe:
			return letsGo(pipe.X, true, errs) && letsGo(pipe.Y, out, errs)
		case syntax.PipeAll:
			return letsGo(pipe.X, true, true) && letsGo(pipe.Y, out, errs)
		}
	}
	return false
}

// readerGone reports whether w is a pipe nothing reads any more. A bash
// subshell that writes to one is killed by SIGPIPE, which ends
// `while :; do echo y; done | head -1`; here the builtin's error is
// dropped and the loop would go on for ever.
func readerGone(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	raw, err := f.SyscallConn()
	if err != nil {
		return false
	}
	gone := false
	raw.Control(func(fd uintptr) {
		var st unix.Stat_t
		if unix.Fstat(int(fd), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
			return
		}
		poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLOUT}}
		n, err := unix.Poll(poll, 0)
		gone = err == nil && n > 0 && poll[0].Revents&(unix.POLLERR|unix.POLLHUP) != 0
		if !gone {
			// macOS says nothing of the kind to poll for a named pipe,
			// the pipe of a <(…). A write of nothing does, and writes
			// nothing.
			_, err = unix.Write(int(fd), nil)
			gone = err == unix.EPIPE
		}
	})
	return gone
}
