// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

// A command line can end with work still going on inside the shell that
// ran it: background jobs, and <(…) or >(…). bash forks for those, so
// they outlive it. safesh cannot fork, so it runs the line in a second
// safesh. That one reports the status when the line ends and stays until
// the rest is done; the first, which the harness is waiting for, exits
// with the status at once.
//
// The two share one socket. The status goes one way. The other way
// nothing is ever sent: its end is the news that the first process has
// gone, and a second that has not yet finished the line then stops, as a
// killed shell would, leaving the programs it started running.

// lineFlag is the first argument of the second safesh: --line=FD.
const lineFlag = "--line="

// detach is set by main: a test of run() interprets in this process.
var detach bool

// startLine runs argv in a second safesh and returns its line's status.
// report is the refusal channel of a nested shell, which it inherits.
func startLine(argv []string, self string, report *os.File) int {
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, "safesh: could not start the process that runs the command line, so nothing was run:", err)
		return 2
	}
	pair, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		return fail(err)
	}
	syscall.CloseOnExec(pair[0])
	ours := os.NewFile(uintptr(pair[0]), "line")
	defer ours.Close()
	if report != nil {
		if _, err := unix.FcntlInt(report.Fd(), unix.F_SETFD, 0); err != nil {
			return fail(err)
		}
	}
	cmd := &exec.Cmd{Path: self,
		Args:  append([]string{argv[0], lineFlag + strconv.Itoa(pair[1])}, argv[1:]...),
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr}
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(signals)
	err = cmd.Start()
	syscall.Close(pair[1])
	if err != nil {
		return fail(err)
	}
	go func() {
		for sig := range signals {
			cmd.Process.Signal(sig)
		}
	}()
	var status [1]byte
	if _, err := io.ReadFull(ours, status[:]); err == nil {
		return int(status[0])
	}
	// It ended without saying: it was killed, or never reached the line.
	cmd.Wait()
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return cmd.ProcessState.ExitCode()
}

// joinLine reads the first argument of the second safesh, and returns the
// socket to the first.
func joinLine(arg string) (*os.File, bool) {
	number, ok := strings.CutPrefix(arg, lineFlag)
	if !ok {
		return nil, false
	}
	fd, err := strconv.Atoi(number)
	if err != nil || fd < 3 {
		return nil, false
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return nil, false
	}
	// No program this shell starts gets it.
	unix.CloseOnExec(fd)
	return os.NewFile(uintptr(fd), "line"), true
}

// lineDone watches for the first process going before the line has ended,
// and returns what tells it the status.
func lineDone(line *os.File, gone func()) func(int, bool) {
	var done atomic.Bool
	go func() {
		var b [1]byte
		line.Read(b[:])
		if !done.Load() {
			gone()
		}
	}()
	return func(status int, quiet bool) {
		done.Store(true)
		// What is left is a shell's subshells: a signal ends them.
		signal.Reset(syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
		// Where nothing left running will use them, this process lets go of
		// the standard streams, so that a harness reading them to their end
		// is not held by a server whose output goes elsewhere.
		if quiet {
			release()
		}
		line.Write([]byte{byte(status)})
	}
}

// release points the standard streams at nothing.
func release() {
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return
	}
	defer null.Close()
	for fd := range 3 {
		unix.Dup2(int(null.Fd()), fd)
	}
}
