// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"
	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"
)

// Process substitution, <(…) and >(…), is the one place where the
// interpreter makes and opens files of its own accord: a named pipe per
// substitution. The library's own handler makes it in $TMPDIR, which
// the command line sets, and opens it by path with the flags of the
// redirection it stands in (create and truncate included), outside the
// redirection handler. A program can swap the pipe for a link in the
// moment between, and the write then lands wherever the link leads.
//
// So safesh has its own handler, and the rule is the one for every
// other write (docs/safesh.md, "The file judged is the file used"):
//
//   - The folder is safesh's choice, from the owner's folder list
//     (temp), never from TMPDIR or any other variable. It is opened
//     with no link followed, and what the kernel says was opened is
//     judged before anything is made in it.
//   - Inside it safesh makes one folder of its own, mode 0700, and
//     holds it open. Every pipe is made, opened and removed by name
//     relative to that descriptor (mkfifoat, openat, unlinkat), never
//     through a path, so moving or replacing the folder changes
//     nothing about where safesh acts.
//   - A pipe is opened with no link followed, never created and never
//     truncated by the open, and the descriptor must be a pipe (fstat)
//     before it is handed on. A link or a file put in the pipe's place
//     is not opened for writing; nothing is written to it.

// scratch is the folder the pipes of one run are made in.
type scratch struct {
	mu   sync.Mutex
	made bool
	base int    // the folder from the folder list, held open
	dir  int    // safesh's own folder inside it, held open
	name string // its name in base
	path string // its path, as the kernel gives it
	// names are the pipes made and not yet removed; live counts the
	// substitutions that still hold the folder's descriptor.
	names map[string]bool
	live  int
	seq   int
}

// retry repeats a system call that a signal interrupted, as the os
// package does for its own.
func retry(call func() (int, error)) (int, error) {
	for {
		fd, err := call()
		if err != unix.EINTR {
			return fd, err
		}
	}
}

// open makes the run's folder, once. The caller holds the lock.
func (sc *scratch) open(pol *Policy) error {
	if sc.made {
		return nil
	}
	var last error = errors.New("the folder list names no temporary folder")
	for _, temp := range pol.Temp {
		base, err := openDirJudged(temp)
		if err != nil {
			last = err
			continue
		}
		// What was opened, as the kernel names it, is what is judged.
		got, ok := fdPath(uintptr(base), temp)
		if !ok || pol.CheckWrite(got) != nil {
			unix.Close(base)
			last = fmt.Errorf("%s is not a folder commands may write", temp)
			continue
		}
		name, dir, err := ownFolder(base)
		if err != nil {
			unix.Close(base)
			last = err
			continue
		}
		sc.base, sc.dir, sc.name, sc.path, sc.made = base, dir, name, got+"/"+name, true
		return nil
	}
	return fmt.Errorf("safesh: process substitution needs a temporary folder from the owner's folder list, and none can be used: %w", last)
}

// ownFolder makes a folder only this account can enter inside the
// folder base holds, and opens it without following a link.
func ownFolder(base int) (string, int, error) {
	for try := 0; ; try++ {
		var random [8]byte
		if _, err := rand.Read(random[:]); err != nil {
			return "", -1, err
		}
		name := "safesh-" + hex.EncodeToString(random[:])
		err := unix.Mkdirat(base, name, 0o700)
		if errors.Is(err, unix.EEXIST) && try < 100 {
			continue
		}
		if err != nil {
			return "", -1, err
		}
		dir, err := retry(func() (int, error) {
			return unix.Openat(base, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		})
		if err != nil {
			return "", -1, err
		}
		var st unix.Stat_t
		if err := unix.Fstat(dir, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || int(st.Uid) != os.Getuid() || st.Mode&0o077 != 0 {
			unix.Close(dir)
			return "", -1, fmt.Errorf("%s was replaced as it was made", name)
		}
		return name, dir, nil
	}
}

// pipe makes a named pipe and returns its name in the run's folder and
// its path.
func (sc *scratch) pipe(pol *Policy) (name, path string, dir int, err error) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if err := sc.open(pol); err != nil {
		return "", "", -1, err
	}
	sc.seq++
	name = "p" + strconv.Itoa(sc.seq)
	if err := mkfifoat(sc.dir, name, 0o600); err != nil {
		return "", "", -1, fmt.Errorf("safesh: cannot make a pipe for a process substitution: %w", err)
	}
	if sc.names == nil {
		sc.names = map[string]bool{}
	}
	sc.names[name] = true
	sc.live++
	return name, sc.path + "/" + name, sc.dir, nil
}

// release ends one substitution: its pipe is removed, by its name in
// the run's folder, and the folder goes with the last one.
func (sc *scratch) release(name string) {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if sc.names[name] {
		unix.Unlinkat(sc.dir, name, 0)
		delete(sc.names, name)
	}
	if sc.live--; sc.live == 0 {
		sc.remove()
	}
}

// finish is called when the command line and everything it left running
// have ended, or been given up on. Any pipe still there, and the folder,
// go now; the descriptors stay while a substitution still holds them.
func (sc *scratch) finish() {
	sc.mu.Lock()
	defer sc.mu.Unlock()
	if !sc.made {
		return
	}
	for name := range sc.names {
		unix.Unlinkat(sc.dir, name, 0)
		delete(sc.names, name)
	}
	if sc.live == 0 {
		sc.remove()
	} else {
		unix.Unlinkat(sc.base, sc.name, unix.AT_REMOVEDIR)
	}
}

// remove takes the folder away and lets go of it. It removes only an
// empty folder, and only by its name in the folder that was judged.
// The caller holds the lock.
func (sc *scratch) remove() {
	if !sc.made {
		return
	}
	unix.Unlinkat(sc.base, sc.name, unix.AT_REMOVEDIR)
	unix.Close(sc.dir)
	unix.Close(sc.base)
	sc.made = false
}

// openPipe opens the pipe called name in the folder dir holds. A link
// is not followed, nothing is created or truncated, and anything but a
// pipe is closed again unread and unwritten.
func openPipe(dir int, name, path string, flag int) (*os.File, error) {
	flag = flag&^(unix.O_CREAT|unix.O_TRUNC|unix.O_EXCL) | unix.O_NOFOLLOW | unix.O_CLOEXEC
	fd, err := retry(func() (int, error) { return unix.Openat(dir, name, flag, 0) })
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
		unix.Close(fd)
		return nil, &os.PathError{Op: "open", Path: path, Err: errors.New("this is no longer the pipe safesh made for the process substitution, so it was not opened")}
	}
	return os.NewFile(uintptr(fd), path), nil
}

// procSubst is the process substitution handler.
func (s *shell) procSubst(ctx context.Context, op syntax.ProcOperator) (*interp.ProcSubstFile, error) {
	if s.refusals.Load() > 0 {
		return nil, errRefused
	}
	var flag int
	switch op {
	case syntax.CmdIn: // the commands inside write to the pipe
		flag = unix.O_WRONLY
	case syntax.CmdOut: // the commands inside read from it
		flag = unix.O_RDONLY
	default:
		return nil, fmt.Errorf("safesh: process substitution %v is not supported", op)
	}
	sc := &s.scratch
	pol, ok := s.policy(interp.HandlerCtx(ctx).Dir)
	if !ok {
		return nil, errRefused
	}
	name, path, dir, err := sc.pipe(pol)
	if err != nil {
		// The library prints this and would run the command with the
		// word missing. A command line that cannot be run as written is
		// stopped instead.
		s.broken.Store(true)
		if s.stop != nil {
			s.stop()
		}
		return nil, err
	}
	// The status of the line waits for what a >(…) writes.
	writes := op == syntax.CmdOut && !s.detachedSubst[interp.HandlerCtx(ctx).Pos]
	if writes {
		s.writers.Add(1)
	}
	return &interp.ProcSubstFile{
		Path: path,
		OpenSubshell: func(ctx context.Context) (io.ReadWriteCloser, error) {
			// Blocks until the other end is opened. If it never is, the
			// statement ending opens both ends for a moment, which does
			// not block, and this open then returns. A pipe moved or
			// replaced meanwhile cannot be reached by its name, and this
			// open would never return.
			opened := make(chan struct{})
			stop := context.AfterFunc(ctx, func() {
				if f, err := openPipe(dir, name, path, unix.O_RDWR|unix.O_NONBLOCK); err == nil {
					defer f.Close()
				}
				select {
				case <-opened:
				case <-time.After(strandedAfter):
					s.strand(path)
				}
			})
			f, err := openPipe(dir, name, path, flag)
			close(opened)
			stop()
			if err != nil {
				return nil, err
			}
			return f, nil
		},
		// The shell itself opening the pipe, as in `> >(cmd)`. The
		// redirection's flags ask to create and truncate; neither
		// reaches the kernel.
		OpenConsumer: func(ctx context.Context, flag int) (io.ReadWriteCloser, error) {
			if s.refusals.Load() > 0 {
				return nil, errRefused
			}
			f, err := openPipe(dir, name, path, flag&(unix.O_ACCMODE|unix.O_APPEND))
			if err != nil {
				return nil, err
			}
			return f, nil
		},
		Cleanup: func() error {
			if writes {
				s.writers.Add(-1)
			}
			sc.release(name)
			return nil
		},
	}, nil
}
