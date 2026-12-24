// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

// Package testexec stands in for the executor in tests.
//
// A test that feeds commands to code that would run them (the engine, a
// guard, a deny or safe list) uses a Fake, which records and never runs
// anything. Real is only for tests about execution itself, and runs
// only the harmless commands the test lists, word for word. A deny
// check that is broken, or mutated away, must cost a failed test and
// nothing else.
package testexec

import (
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Runner is the shape of engine.Options.RunCommand.
type Runner = func(*exec.Cmd) error

// errRefused is what a caller sees for a command that was not expected.
var errRefused = errors.New("testexec: refused; nothing ran")

// Sh is the argument vector doit starts for a shell command.
func Sh(command string) []string { return []string{"sh", "-c", command} }

// Fake records the commands it is asked to start and runs none of them.
// A command that was not expected fails the test.
type Fake struct {
	t testing.TB

	mu     sync.Mutex
	expect []expectation
	calls  [][]string
}

type expectation struct {
	argv []string
	act  func(*exec.Cmd) error
}

// New returns a Fake that expects no command at all.
func New(t testing.TB) *Fake { return &Fake{t: t} }

// Expect lets argv be "started": it is recorded and reported as a
// success.
func (f *Fake) Expect(argv ...string) *Fake {
	return f.Do(func(*exec.Cmd) error { return nil }, argv...)
}

// Prints is Expect for a command whose caller reads its standard output.
func (f *Fake) Prints(stdout string, argv ...string) *Fake {
	return f.Do(func(cmd *exec.Cmd) error {
		_, err := io.WriteString(cmd.Stdout, stdout)
		return err
	}, argv...)
}

// Do is Expect with act standing in for the command. act is Go code in
// the test; it must not start a process.
func (f *Fake) Do(act func(*exec.Cmd) error, argv ...string) *Fake {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expect = append(f.expect, expectation{argv, act})
	return f
}

// Run is the Runner.
func (f *Fake) Run(cmd *exec.Cmd) error {
	f.mu.Lock()
	f.calls = append(f.calls, slices.Clone(cmd.Args))
	var act func(*exec.Cmd) error
	for _, e := range f.expect {
		if slices.Equal(e.argv, cmd.Args) {
			act = e.act
		}
	}
	f.mu.Unlock()
	if act == nil {
		f.t.Errorf("the fake recorded %q, which this test does not expect to be started", cmd.Args)
		return errRefused
	}
	return act(cmd)
}

// Calls returns the argument vectors recorded so far.
func (f *Fake) Calls() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

// forbidden matches words that must never reach a real executor, however
// harmless the command around them looks.
var forbidden = regexp.MustCompile(`(^|[^A-Za-z0-9_-])rm([^A-Za-z0-9_-]|$)|/Users/|\$HOME|\$\{HOME|~`)

// Real returns a Runner that really runs, for tests about execution
// itself. Only the argument vectors listed, compared word for word, are
// started, and only from a system directory. Anything else fails the
// test and does not run.
func Real(t testing.TB, allowed ...[]string) Runner {
	t.Helper()
	for _, argv := range allowed {
		if why := unsafeWord(argv); why != "" {
			t.Fatalf("testexec.Real: %q must not reach a real executor: %s", argv, why)
		}
	}
	return func(cmd *exec.Cmd) error {
		ok := slices.ContainsFunc(allowed, func(a []string) bool { return slices.Equal(a, cmd.Args) })
		if dir := filepath.Dir(cmd.Path); !ok || (dir != "/bin" && dir != "/usr/bin") {
			t.Errorf("testexec.Real refused %q (program %s): not one of the listed commands", cmd.Args, cmd.Path)
			return errRefused
		}
		return cmd.Run()
	}
}

func unsafeWord(argv []string) string {
	for _, w := range argv {
		if w == "/" || strings.HasPrefix(w, "/ ") || strings.Contains(w, " / ") || strings.HasSuffix(w, " /") {
			return "it names the root directory"
		}
		if m := forbidden.FindString(w); m != "" {
			return fmt.Sprintf("it contains %q", m)
		}
	}
	return ""
}
