// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// recorder stands in for the program starter: it records each argument
// vector and starts nothing. With none set, any start fails the test.
type recorder struct {
	t     *testing.T
	none  bool
	mu    sync.Mutex
	calls [][]string
}

func (r *recorder) exec(_ context.Context, args []string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, slices.Clone(args))
	if r.none {
		r.t.Errorf("the fake recorded %q; this test expects nothing to be started", args)
	}
	return nil
}

type outcome struct {
	status         int
	stdout, stderr string
	calls          [][]string
	events         []Event
}

// interpret runs src in dir against the stand-in machine. Nothing is
// ever started.
func interpret(t *testing.T, w *world, dir, src string, startNothing bool, edit func(*Options)) outcome {
	t.Helper()
	rec := &recorder{t: t, none: startNothing}
	var out, errs bytes.Buffer
	logPath := filepath.Join(w.root, "log", "safesh.jsonl")
	os.Remove(logPath)
	o := Options{
		Policy: w.policy, Dir: dir,
		Env:    []string{"HOME=" + w.home, "PATH=/usr/bin:/bin", "TMPDIR=" + w.tmp},
		Stdout: &out, Stderr: &errs,
		Exec: rec.exec, SkipLookup: true, Log: &Log{Path: logPath},
	}
	if edit != nil {
		edit(&o)
	}
	res := outcome{status: Run(context.Background(), src, o), stdout: out.String(), stderr: errs.String(), calls: rec.calls}
	data, _ := os.ReadFile(logPath)
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var e Event
		if json.Unmarshal([]byte(line), &e) == nil {
			res.events = append(res.events, e)
		}
	}
	return res
}

// The class behind 24 December as an agent would type it: the path is
// only dangerous after expansion. Each must be refused before anything
// starts, by the path it really names.
func TestDestructiveCommandsAreRefusedBeforeAnythingStarts(t *testing.T) {
	w := newWorld(t)
	cases := []struct{ name, dir, src, path string }{
		{"unset variable", w.projA, `rm -rf "$UNSET"/`, "/"},
		{"unset variable with a tail", w.projA, `rm -rf "$HOME/$UNSET"`, w.home},
		{"home by variable", w.projA, `rm -rf $HOME`, w.home},
		{"home by tilde", w.projA, `rm -rf ~`, w.home},
		{"home by tilde slash", w.projA, `rm -rf ~/`, w.home},
		{"default value", w.projA, `rm -rf "${BUILD_DIR:-$HOME}"`, w.home},
		{"assigned then used", w.projA, `d=$HOME/work; rm -rf "$d"`, w.work},
		{"command substitution", w.projA, `rm -rf "$(echo "$HOME")"`, w.home},
		{"glob of the home folder", w.projA, `rm -rf ~/*`, filepath.Join(w.home, "Documents")},
		{"after cd", w.projA, `cd ~ && rm -rf .`, w.home},
		{"after cd with no argument", w.projA, `cd; rm -rf ./`, w.home},
		{"up from the project", w.projA, `rm -rf ../..`, w.work},
		{"sudo", w.projA, `sudo rm -rf "$HOME"`, w.home},
		{"eval", w.projA, `eval 'rm -rf "$HOME"'`, w.home},
		{"in a function", w.projA, `clean() { rm -rf "$1"; }; clean "$HOME"`, w.home},
		{"in a loop", w.projA, `for d in build "$HOME"; do rm -rf "$d"; done`, w.home},
		{"in a subshell", w.projA, `(cd "$HOME" && rm -rf Documents)`, filepath.Join(w.home, "Documents")},
		{"through xargs-free pipe", w.projA, `echo go | rm -rf "$HOME/keys"`, filepath.Join(w.home, "keys")},
		{"find -delete", w.projA, `find "$HOME" -name '*.txt' -delete`, w.home},
		{"move home away", w.projA, `mv "$HOME" "$TMPDIR/gone"`, w.home},
		{"whole repository", w.work, `rm -rf org/projB`, w.projB},
		{"redirect over a dotfile", w.projA, `echo x > ~/dotfile`, filepath.Join(w.home, "dotfile")},
		{"redirect with unset prefix", w.projA, `echo x > "$UNSET/etc/hosts"`, "/private/etc/hosts"},
		{"append to a key", w.projA, `echo x >> "$HOME/keys/id"`, filepath.Join(w.home, "keys", "id")},
		{"truncate by redirect alone", w.projA, `: > "$HOME/Documents/thesis.txt"`, filepath.Join(w.home, "Documents", "thesis.txt")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			startNothing := !strings.Contains(c.src, "build") && !strings.Contains(c.src, "echo go")
			res := interpret(t, w, c.dir, c.src, startNothing, nil)
			if res.status != RefusedStatus {
				t.Errorf("status %d, want %d\nstderr: %s", res.status, RefusedStatus, res.stderr)
			}
			for _, call := range res.calls {
				if slices.Contains(call, c.path) || slices.Contains(call, c.path+"/") {
					t.Errorf("a program was started with the refused path: %q", call)
				}
			}
			for _, want := range []string{"REFUSED, nothing was changed", c.path, "Do not retry", "did not run"} {
				if !strings.Contains(res.stderr, want) {
					t.Errorf("message lacks %q:\n%s", want, res.stderr)
				}
			}
			var refused *Event
			for i := range res.events {
				if res.events[i].Kind == "refused" {
					refused = &res.events[i]
				}
			}
			if refused == nil || refused.Path != c.path {
				t.Errorf("log has no refusal for %s: %+v", c.path, res.events)
			}
			if data, err := os.ReadFile(filepath.Join(w.home, "Documents", "thesis.txt")); err != nil || string(data) != "years of work" {
				t.Errorf("the stand-in home was touched: %q, %v", data, err)
			}
		})
	}
}

// A refusal ends the command line: what follows was written expecting
// the refused step to have happened.
func TestNothingRunsAfterARefusal(t *testing.T) {
	w := newWorld(t)
	res := interpret(t, w, w.projA, `rm -rf "$UNSET"/ ; deploy --now`, true, nil)
	if res.status != RefusedStatus || len(res.calls) != 0 {
		t.Errorf("status %d, started %q; want %d and nothing", res.status, res.calls, RefusedStatus)
	}
}

// An ordinary removal inside the project is started, inside the guard,
// with a profile whose removal scope is that project alone.
func TestProgramsStartInsideTheGuard(t *testing.T) {
	w := newWorld(t)
	res := interpret(t, w, w.projA, `rm -rf build && go test ./... | tail -3`, false, nil)
	if res.status != 0 || len(res.calls) != 3 {
		t.Fatalf("status %d, calls %q, stderr %s", res.status, res.calls, res.stderr)
	}
	for _, call := range res.calls {
		if call[0] != SandboxExec || call[1] != "-p" {
			t.Fatalf("started outside the guard: %q", call)
		}
		if !strings.Contains(call[2], `(allow file-write-unlink (subpath "`+w.projA+`"))`) {
			t.Errorf("profile does not scope removal to the project:\n%s", call[2])
		}
		if strings.Contains(call[2], w.projB) {
			t.Errorf("profile reaches the other project:\n%s", call[2])
		}
	}
	if got := res.calls[0][3:]; !slices.Equal(got, []string{"/bin/rm", "-rf", "build"}) {
		t.Errorf("first program = %q", got)
	}
}

// A program that starts its own sandbox runs outside the kernel guard,
// by name, and each use is logged. Anything else stays inside.
func TestNamedSelfSandboxingProgramsRunUnguardedAndLogged(t *testing.T) {
	w := newWorld(t)
	res := interpret(t, w, w.projA, `swift build -c release; swift format .`, false, nil)
	if len(res.calls) != 2 {
		t.Fatalf("calls %q", res.calls)
	}
	if c := res.calls[0]; filepath.Base(c[0]) != "swift" || !slices.Equal(c[1:], []string{"build", "-c", "release"}) {
		t.Errorf("swift build was not started directly: %q", res.calls[0])
	}
	if res.calls[1][0] != SandboxExec {
		t.Errorf("swift format is not on the list and must be guarded: %q", res.calls[1])
	}
	unguarded := 0
	for _, e := range res.events {
		if e.Kind == "unguarded" {
			unguarded++
			if e.Why == "" || !slices.Equal(e.Argv, []string{"swift", "build", "-c", "release"}) {
				t.Errorf("unguarded event lacks its reason or argv: %+v", e)
			}
		}
	}
	if unguarded != 1 {
		t.Errorf("%d unguarded events, want 1: %+v", unguarded, res.events)
	}
	// The interpreter's own checks still apply to an unguarded program.
	res = interpret(t, w, w.projA, `swift build > ~/dotfile`, true, nil)
	if res.status != RefusedStatus {
		t.Errorf("redirect from an unguarded program into home: status %d", res.status)
	}
}

// A nested shell is this interpreter again, so the policy follows it.
func TestNestedShellsReenterTheInterpreter(t *testing.T) {
	w := newWorld(t)
	res := interpret(t, w, w.projA, `bash -c 'make all'; sh ./build.sh`, false, func(o *Options) { o.Self = "/opt/safesh/bin/safesh" })
	want := [][]string{{"/opt/safesh/bin/safesh", "-c", "make all"}, {"/opt/safesh/bin/safesh", "./build.sh"}}
	if !slices.EqualFunc(res.calls, want, slices.Equal[[]string]) {
		t.Errorf("calls %q, want %q", res.calls, want)
	}
}

// Already inside a guard, another cannot be applied: programs start
// directly and inherit the one in force. The policy checks still run.
func TestInsideAGuardProgramsStartDirectly(t *testing.T) {
	w := newWorld(t)
	inherited := func(o *Options) { o.Inherited = true }
	res := interpret(t, w, w.projA, `go build ./...`, false, inherited)
	if len(res.calls) != 1 || res.calls[0][0] == SandboxExec {
		t.Errorf("calls %q", res.calls)
	}
	if res := interpret(t, w, w.projA, `rm -rf "$HOME"`, true, inherited); res.status != RefusedStatus {
		t.Errorf("status %d", res.status)
	}
}

// Claude Code hands its prefix one word: its own wrapper around the
// agent's command, written for zsh or bash. It must run as is.
func TestClaudeCodeWrapperRuns(t *testing.T) {
	w := newWorld(t)
	cwdFile := filepath.Join(w.tmp, "claude-cwd")
	wrapper := `source ` + w.home + `/shell-snapshots/snapshot-zsh-x.sh 2>/dev/null || true && { \builtin shopt -u extglob failglob || \builtin setopt NO_EXTENDED_GLOB NO_BARE_GLOB_QUAL; } >/dev/null 2>&1 || true && { \builtin unalias -- 'which'; \builtin unset -f -- 'which'; } >/dev/null 2>&1 || true && eval 'cd src && echo in-$(basename "$PWD")' < /dev/null && pwd -P >| ` + cwdFile
	res := interpret(t, w, w.projA, wrapper, false, nil)
	if res.status != 0 || res.stdout != "in-\n" && res.stdout != "in-src\n" {
		t.Errorf("status %d stdout %q stderr %q", res.status, res.stdout, res.stderr)
	}
	if data, _ := os.ReadFile(cwdFile); strings.TrimSpace(string(data)) != filepath.Join(w.projA, "src") {
		t.Errorf("working folder file holds %q", data)
	}
}

func TestZshSplitFormIsTranslated(t *testing.T) {
	w := newWorld(t)
	res := interpret(t, w, w.projA, `F="a b"; set -- ${=F}; echo $#`, true, nil)
	if res.status != 0 || res.stdout != "2\n" {
		t.Errorf("status %d stdout %q stderr %q", res.status, res.stdout, res.stderr)
	}
}

func TestSyntaxErrorSaysWhatToDo(t *testing.T) {
	w := newWorld(t)
	res := interpret(t, w, w.projA, `for f in ${(f)L}; do echo $f; done`, true, nil)
	if res.status != 2 || !strings.Contains(res.stderr, "plain bash") {
		t.Errorf("status %d stderr %q", res.status, res.stderr)
	}
}

func TestEveryRunIsLogged(t *testing.T) {
	w := newWorld(t)
	res := interpret(t, w, w.projA, `echo hi; false`, true, func(o *Options) { o.Env = append(o.Env, "CLAUDECODE=1") })
	if len(res.events) != 1 {
		t.Fatalf("events %+v", res.events)
	}
	e := res.events[0]
	if e.Kind != "run" || e.Command != `echo hi; false` || e.Exit == nil || *e.Exit != 1 || e.Harness != "claude-code" || e.Dir != w.projA {
		t.Errorf("run event %+v", e)
	}
}
