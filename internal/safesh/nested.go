// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
	"mvdan.cc/sh/v3/interp"
)

// A shell a command starts (`bash -c`, `sh script`, safesh by its own
// path) is this interpreter again, in a process of its own. A refusal
// there must not come back as an exit status: the command line that
// started it can throw the status away (`…; echo next`) and its
// standard error too (`2>/dev/null`), and then the refusal is silent
// and the rest of the line runs as if the refused step had happened.
//
// So a nested shell reports each refusal to the shell that started it
// on a channel of its own: a pipe whose writing end the nested shell
// inherits, named in its first argument (--nested=FD), which only
// safesh writes. The shell that started it counts the refusal as its
// own: it stops the command line, exits 126, and the message comes out
// on the standard error of the outermost safesh, which no command line
// can redirect. The nested shell prints nothing itself, so the message
// appears once.
//
// The descriptor is inherited by the other programs the command line
// starts while the nested shell runs. A program that writes to it can
// only add a refusal, never take one away.

// The shell that starts one also hands it what it cannot work out for
// itself, as the second argument (--from=). Only safesh puts it there,
// ahead of every word of the command line's own, and a shell takes one.
type Handover struct {
	// Session is the key of the session the outermost shell was started
	// in. The command line chooses a nested shell's environment.
	Session string `json:"session,omitempty"`
	// Stdout and Stderr are the judged paths where those streams are
	// files the shells above hold open, to be judged here as they are
	// there. A stream they were themselves given by the harness is not.
	Stdout string `json:"stdout,omitempty"`
	Stderr string `json:"stderr,omitempty"`
	// Files are the owner's files that have been there: without one, a
	// shell started while work runs refuses rather than take the default.
	Files []string `json:"files,omitempty"`
}

const handoverFlag = "--from="

func (h Handover) argument() string {
	data, err := json.Marshal(h)
	if err != nil {
		panic("safesh: a handover does not encode: " + err.Error())
	}
	return handoverFlag + string(data)
}

// ReadHandover reads the second argument of a nested shell.
func ReadHandover(arg string) (Handover, bool) {
	var h Handover
	text, ok := strings.CutPrefix(arg, handoverFlag)
	if !ok || json.Unmarshal([]byte(text), &h) != nil {
		return Handover{}, false
	}
	return h, true
}

// refusalReport is one line on the channel.
type refusalReport struct {
	// Refused is the message for the agent, as Refusal.Message wrote it.
	Refused string `json:"refused"`
}

// NestedArgument is the first argument of a nested shell that reports
// refusals on the descriptor fd.
func NestedArgument(fd uintptr) string {
	return NestedFlag + "=" + strconv.FormatUint(uint64(fd), 10)
}

// NestedChannel reads the first argument of a safesh a command started.
// nested says it is one; report is where it sends its refusals, or nil
// when it was given no channel, or one that is not a pipe.
func NestedChannel(arg string) (nested bool, report *os.File) {
	if arg == NestedFlag {
		return true, nil
	}
	number, ok := strings.CutPrefix(arg, NestedFlag+"=")
	if !ok {
		return false, nil
	}
	fd, err := strconv.Atoi(number)
	if err != nil || fd < 3 {
		return true, nil
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
		return true, nil
	}
	// The programs this shell starts do not get it; its own nested
	// shells get a channel to this shell instead.
	unix.CloseOnExec(fd)
	return true, os.NewFile(uintptr(fd), "refusals")
}

// SendRefusal writes one refusal to the channel a nested shell was
// given. It reports whether the shell that started it will get it.
func SendRefusal(report io.Writer, message string) bool {
	if report == nil {
		return false
	}
	line, err := json.Marshal(refusalReport{Refused: message})
	if err != nil {
		return false
	}
	_, err = report.Write(append(line, '\n'))
	return err == nil
}

// startNested starts a nested shell with a channel for its refusals,
// and takes each refusal it reports as this shell's own.
func (s *shell) startNested(ctx context.Context, next interp.ExecHandlerFunc, self string, args []string) error {
	hc := interp.HandlerCtx(ctx)
	from := Handover{Session: s.session(), Stdout: s.heldPath(hc.Stdout), Stderr: s.heldPath(hc.Stderr)}
	if s.o.Watch != nil {
		from.Files = s.o.Watch.Present()
	}
	args = append([]string{from.argument()}, args...)
	r, w, err := os.Pipe()
	if err != nil {
		return next(ctx, append([]string{self, NestedFlag}, args...))
	}
	defer r.Close()
	// Fd puts the descriptor in blocking mode, which the nested shell
	// wants, and it must survive the start of that shell.
	wfd := w.Fd()
	if _, err := unix.FcntlInt(wfd, unix.F_SETFD, 0); err != nil {
		w.Close()
		return next(ctx, append([]string{self, NestedFlag}, args...))
	}
	err = next(ctx, append([]string{self, NestedArgument(wfd)}, args...))
	w.Close()
	// The nested shell has ended, so everything it reported is in the
	// pipe. Another program may still hold the writing end, so the end
	// of the data, not of the file, is where reading stops.
	rfd := int(r.Fd())
	unix.SetNonblock(rfd, true)
	var data []byte
	buf := make([]byte, 4096)
	for len(data) < 1<<20 {
		n, rerr := unix.Read(rfd, buf)
		if rerr == unix.EINTR {
			continue
		}
		if n <= 0 || rerr != nil {
			break
		}
		data = append(data, buf[:n]...)
	}
	refused := false
	for _, line := range strings.Split(string(data), "\n") {
		var report refusalReport
		if json.Unmarshal([]byte(line), &report) != nil || report.Refused == "" {
			continue
		}
		refused = true
		s.deliver(report.Refused)
	}
	if refused {
		return errRefused
	}
	return err
}

// deliver makes a refusal known: counted, said, and the run stopped.
// The outermost shell says it on its own standard error, not the
// command's, which the command line may have sent to /dev/null. A
// nested shell hands it to the shell that started it instead.
//
// After the status has been given neither may be read by anyone (the
// streams may point at nothing, and the shell that started a nested one
// has read its channel for the last time), so it is kept for the
// session's next command line too.
func (s *shell) deliver(message string) {
	s.mu.Lock()
	s.refusals.Add(1)
	// A shell and the one it started can refuse the same file.
	if s.said[message] {
		s.mu.Unlock()
		if s.stop != nil {
			s.stop()
		}
		return
	}
	if s.said == nil {
		s.said = map[string]bool{}
	}
	s.said[message] = true
	if s.ended.Load() {
		s.leaveNotice(message)
	}
	if !SendRefusal(s.o.Report, message) {
		after := "  safesh stopped this command line here: the rest of it did not run.\n"
		if s.ended.Load() {
			after = "  This was in work the command line left running, after its status was given. safesh stopped that work;\n" +
				"  a program started inside a nested shell may still be running.\n"
		}
		fmt.Fprint(s.o.Stderr, message+after)
	}
	s.mu.Unlock()
	if s.stop != nil {
		s.stop()
	}
}
