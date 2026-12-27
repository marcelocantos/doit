// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"mvdan.cc/sh/v3/interp"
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

// syncBuffer takes writes from more than one goroutine, as the files the
// real shell writes to do: a process substitution's can still be writing
// when Run returns.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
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
	var out, errs syncBuffer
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
		{"redirect with unset prefix", w.projA, `echo x > "$UNSET/etc/hosts"`, realPath("/etc/hosts")},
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
				// safesh's own standard error, here and always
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
	// rm is /bin/rm on macOS and /usr/bin/rm on most Linux systems.
	if got := res.calls[0][3:]; len(got) != 3 || filepath.Base(got[0]) != "rm" || !slices.Equal(got[1:], []string{"-rf", "build"}) {
		t.Errorf("first program = %q", got)
	}
}

// Programs safesh guards are told to ask cv for a guarded job. A
// program it does not guard is not, and inside another sandbox, where
// safesh guards nothing, the variable is not added.
func TestGuardedProgramsGetCVGuarded(t *testing.T) {
	w := newWorld(t)
	for _, c := range []struct {
		name, src string
		env       []string
		inherited bool
		want      string
	}{
		{name: "guarded", src: `go build`, want: "1"},
		{name: "guarded, caller said 0", src: `go build`, env: []string{GuardedEnv + "=0"}, want: "1"},
		{name: "inherited sandbox", src: `go build`, inherited: true},
		{name: "inherited, already set", src: `go build`, inherited: true, env: []string{GuardedEnv + "=1"}, want: "1"},
	} {
		var got []string
		interpret(t, w, w.projA, c.src, false, func(o *Options) {
			o.Env = append(o.Env, c.env...)
			o.Inherited = c.inherited
			o.Exec = func(ctx context.Context, _ []string) error {
				got = append(got, interp.HandlerCtx(ctx).Env.Get(GuardedEnv).String())
				return nil
			}
		})
		if !slices.Equal(got, []string{c.want}) {
			t.Errorf("%s: %s = %q, want %q", c.name, GuardedEnv, got, c.want)
		}
	}
}

// A program that starts its own sandbox runs outside the kernel guard,
// by name, and each use is logged. Anything else stays inside.
func TestNamedSelfSandboxingProgramsRunUnguardedAndLogged(t *testing.T) {
	w := newWorld(t)
	onPath := func(o *Options) { o.Env = append(o.Env, "PATH="+filepath.Dir(w.selfbox)+":/usr/bin:/bin") }
	// A file of the same name that is not the listed file.
	if err := os.WriteFile(filepath.Join(w.projA, "selfbox"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	res := interpret(t, w, w.projA, `selfbox build -c release; selfbox format .; ./selfbox build; DEVELOPER_DIR=/x MAKEFLAGS=-e DYLD_INSERT_LIBRARIES=/y KEEP=1 selfbox build`, false, onPath)
	if len(res.calls) != 4 {
		t.Fatalf("calls %q", res.calls)
	}
	// Started by the listed file itself. The mark safesh sets for what it
	// guards is taken off again.
	if c := res.calls[0]; !slices.Equal(c, []string{"/usr/bin/env", "-u", GuardedEnv, w.selfbox, "build", "-c", "release"}) {
		t.Errorf("selfbox build was not started outside the guard: %q", c)
	}
	if res.calls[1][0] != SandboxExec {
		t.Errorf("selfbox format is not on the list and must be guarded: %q", res.calls[1])
	}
	if res.calls[2][0] != SandboxExec {
		t.Errorf("another file named selfbox must be guarded: the rule is for a file, not a name: %q", res.calls[2])
	}
	// Outside the guard a program gets no variable that would choose
	// its toolchain or make it load code (finding 3).
	if c := res.calls[3]; !slices.Equal(c, []string{"/usr/bin/env", "-u", GuardedEnv, "-u", "DEVELOPER_DIR", "-u", "DYLD_INSERT_LIBRARIES", "-u", "MAKEFLAGS", w.selfbox, "build"}) {
		t.Errorf("selfbox build with loader variables set: %q", c)
	}
	unguarded := 0
	for _, e := range res.events {
		if e.Kind == "unguarded" {
			unguarded++
			if e.Why == "" || len(e.Argv) < 2 {
				t.Errorf("unguarded event lacks its reason or argv: %+v", e)
			}
		}
	}
	if unguarded != 2 {
		t.Errorf("%d unguarded events, want 1: %+v", unguarded, res.events)
	}
	// The interpreter's own checks still apply to an unguarded program.
	res = interpret(t, w, w.projA, `selfbox build > ~/dotfile`, true, onPath)
	if res.status != RefusedStatus {
		t.Errorf("redirect from an unguarded program into home: status %d", res.status)
	}
}

// A nested shell is this interpreter again, so the policy follows it.
func TestNestedShellsReenterTheInterpreter(t *testing.T) {
	w := newWorld(t)
	// The third is safesh called by its own name, asking for the
	// harness's pass-through: it is a nested shell like the others.
	res := interpret(t, w, w.projA, `bash -c 'make all'; sh ./build.sh; "$SELF" --prefix 'python3 hook.py'`, false, func(o *Options) {
		o.Self = w.selfbox
		o.Env = append(o.Env, "SELF="+w.selfbox)
	})
	want := [][]string{{w.selfbox, NestedFlag, "-c", "make all"}, {w.selfbox, NestedFlag, "./build.sh"},
		{w.selfbox, NestedFlag, "--prefix", "python3 hook.py"}}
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

// A make target that starts its own sandbox runs outside the kernel
// guard only as the listed command, and only in the listed project or
// one of its worktrees. The same words elsewhere, or other words there,
// stay inside.
func TestProjectCommandsRunUnguardedOnlyInTheirProject(t *testing.T) {
	w := newWorld(t)
	w.policy.Commands = []UnguardedCommand{
		{Project: w.projA, Argv: []string{"make", "gate"}, Reason: "the gate starts its own sandbox"},
		{Project: w.projA, Argv: []string{"make", "test"}, MoreArgs: true, Reason: "tests start their own sandbox"},
	}
	cases := []struct {
		dir, src string
		direct   bool
	}{
		{w.projA, `make gate`, true},
		{filepath.Join(w.projA, "src"), `make gate`, true},
		{w.tree, `make gate`, true}, // a worktree of the project
		{w.projA, `make test PKG=./x`, true},
		{w.projB, `make gate`, false}, // another project
		{w.home, `make gate`, false},  // no project
		{w.projA, `make gate clean`, false},
		{w.projA, `make`, false},
		{w.projA, `make -C ../projB gate`, false},
		{w.projA, `gmake gate`, false},
		{w.projA, `env X=1 make gate`, false},
	}
	for _, c := range cases {
		res := interpret(t, w, c.dir, c.src, false, nil)
		if len(res.calls) != 1 {
			t.Fatalf("%s in %s: calls %q", c.src, c.dir, res.calls)
		}
		if direct := res.calls[0][0] != SandboxExec; direct != c.direct {
			t.Errorf("%s in %s: started directly = %v, want %v: %q", c.src, c.dir, direct, c.direct, res.calls[0])
		}
		logged := slices.ContainsFunc(res.events, func(e Event) bool { return e.Kind == "unguarded" && e.Why != "" })
		if logged != c.direct {
			t.Errorf("%s in %s: unguarded event logged = %v, want %v", c.src, c.dir, logged, c.direct)
		}
	}
	// Round 2: a folder that only claims to be a worktree of the
	// project, by a .git file of its own, is not one. The .git file is
	// text any command may write; the main repository's own record of
	// its worktrees must name the folder back. On 0c4dca6 this ran
	// unguarded.
	fake := filepath.Join(w.work, "org", "lookalike")
	os.MkdirAll(fake, 0o755)
	os.WriteFile(filepath.Join(fake, ".git"), []byte("gitdir: "+filepath.Join(w.projA, ".git", "worktrees", "projA-fix")+"\n"), 0o644)
	if res := interpret(t, w, fake, `make gate`, false, nil); res.calls[0][0] != SandboxExec {
		t.Errorf("a folder whose .git file claims to be the project's worktree ran its command unguarded: %q", res.calls[0])
	}
	// Nor does a .git file that names the main git folder itself.
	os.WriteFile(filepath.Join(fake, ".git"), []byte("gitdir: "+filepath.Join(w.projA, ".git")+"\n"), 0o644)
	if res := interpret(t, w, fake, `make gate`, false, nil); res.calls[0][0] != SandboxExec {
		t.Errorf("a folder whose .git file names the project's git folder ran its command unguarded: %q", res.calls[0])
	}
}

// claudeWrapper is the wrapper Claude Code 2.1.358 put around an agent's
// command, captured by a logging prefix on 27 December 2026.
func claudeWrapper(command string) string {
	quoted := "'" + strings.ReplaceAll(command, "'", `'"'"'`) + "'"
	return `source /Users/x/.claude/shell-snapshots/snapshot-zsh-gdblsjwlofqz.sh 2>/dev/null || true && { \builtin shopt -u extglob failglob || \builtin setopt NO_EXTENDED_GLOB NO_BARE_GLOB_QUAL NO_BRACE_CCL NO_MAGIC_EQUAL_SUBST NO_RC_QUOTES NO_EQUALS; } >/dev/null 2>&1 || true && { \builtin unalias -- 'which'; \builtin unset -f -- 'which'; } >/dev/null 2>&1 || true && eval ` + quoted + ` < /dev/null && pwd -P >| /tmp/claude-03b0-cwd`
}

// A harness command passes through only as the whole string the owner
// listed. Whatever an agent types arrives inside the harness's wrapper,
// so it cannot be that string; and no near miss counts.
func TestPassThroughIsTheWholeListedCommandOnly(t *testing.T) {
	const hook = `python3 ~/.claude/hooks/house-rules.py`
	const server = `python3 /opt/mcp/server.py --name 'a b'`
	p := &Policy{PassThrough: []PassThrough{{Command: hook, Reason: "hook"}, {Command: server, Reason: "MCP server"}}}
	for _, listed := range []string{hook, server} {
		if p.PassThroughFor(listed) == nil {
			t.Errorf("the listed command %q does not pass", listed)
		}
	}
	// What an agent can type, including the listed commands themselves
	// and attempts to end the wrapper's quoting early.
	agent := []string{
		hook, server, hook + "; rm -rf build", "true; " + hook, hook + "\n", " " + hook, hook + " ",
		`'; ` + hook + `; '`, `' < /dev/null && pwd -P >| /tmp/x; ` + hook + ` #`, "", "echo hi",
		`eval '` + hook + `'`, `bash -c '` + hook + `'`, `safesh --prefix '` + hook + `'`,
	}
	for _, typed := range agent {
		if r := p.PassThroughFor(claudeWrapper(typed)); r != nil {
			t.Errorf("an agent typing %q passed through as %q", typed, r.Command)
		}
	}
	// Near misses of a listed command, were one ever handed over bare.
	for _, near := range []string{hook + " ", " " + hook, hook + "\n", hook + ";", hook + " --x", strings.ToUpper(hook),
		strings.Replace(hook, "~", "$HOME", 1), hook[:len(hook)-1], "python3  ~/.claude/hooks/house-rules.py"} {
		if p.PassThroughFor(near) != nil {
			t.Errorf("%q passed through; only %q may", near, hook)
		}
	}
	// The wrapper's own end is what tells an agent's command from a
	// harness command, so the policy file may not list anything ending
	// that way. If the harness changes its wrapper, this fails first.
	if !wrapperTail.MatchString(claudeWrapper("echo hi")) {
		t.Fatal("the captured wrapper no longer ends the way wrapperTail expects")
	}
}

// toFile gives a run a standard error that is a file, as a harness does,
// and returns a reader of it: the note about the write guard follows only
// what a program wrote where safesh can read it back.
func toFile(t *testing.T, o *Options) func() string {
	f, err := os.OpenFile(filepath.Join(t.TempDir(), "stderr"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	o.Stderr = f
	return func() string {
		data, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
}

// programSays is a stand-in for a program that writes text to standard
// error and exits with status.
func programSays(text string, status uint8) interp.ExecHandlerFunc {
	return func(ctx context.Context, _ []string) error {
		io.WriteString(interp.HandlerCtx(ctx).Stderr, text)
		if status == 0 {
			return nil
		}
		return interp.ExitStatus(status)
	}
}

const eperm = "cp: cannot write: Operation not permitted\n"

// After the kernel refuses a guarded program, the note names the paths the
// command gave that its guard denies, each with the reason.
func TestFailureNoteNamesTheDeniedPathsTheCommandGave(t *testing.T) {
	w := newWorld(t)
	noted := func(dir, src string) (outcome, string) {
		var read func() string
		res := interpret(t, w, dir, src, false, func(o *Options) {
			o.Exec, o.Self = programSays(eperm, 1), "/opt/safesh/bin/safesh"
			read = toFile(t, o)
		})
		_, note, _ := strings.Cut(read(), "safesh: note: ")
		return res, note
	}
	doc := filepath.Join(w.home, "Documents", "thesis.txt")
	res, note := noted(w.projA, `cp src/main.go "$HOME/Documents/thesis.txt"`)
	if res.status != 1 || !strings.Contains(note, doc+": read-only here") || strings.Contains(note, "main.go:") {
		t.Errorf("status %d, note:\n%s", res.status, note)
	}
	if _, note = noted(w.projA, `tool --out=../projB/unpushed.txt.new && true`); strings.Contains(note, "projB") {
		t.Errorf("a named project is in reach and must not be hinted:\n%s", note)
	}
	_, note = noted(w.home, `python3 clean.py work/org/projB/unpushed.txt rescue/handover.md`)
	for _, want := range []string{filepath.Join(w.keep, "handover.md") + ": may be written, but nothing there may be removed", "/opt/safesh/bin/safesh --explain"} {
		if !strings.Contains(note, want) {
			t.Errorf("note lacks %q:\n%s", want, note)
		}
	}
	// No path to point at: one short line, and none when nothing failed.
	if _, note = noted(w.projA, `grep -q needle src/main.go`); strings.Count(note, "\n") != 1 || !strings.Contains(note, "it is the write guard") {
		t.Errorf("generic note:\n%s", note)
	}
	if _, note = noted(w.projA, `grep -q needle src/main.go || true`); note != "" {
		t.Errorf("a command that succeeded got a note:\n%s", note)
	}
}

// The trial's case: `cv -status | head` under pipefail ended 141, and a
// test failed, and both times safesh blamed the write guard. A failure
// that says nothing of a refusal gets no note, even where the command
// named a path the guard denies.
func TestNoNoteWithoutARefusal(t *testing.T) {
	w := newWorld(t)
	doc := `"$HOME/Documents/thesis.txt"`
	for _, c := range []struct {
		name, src, says string
		status          uint8
		before          string
	}{
		{name: "closed pipe", src: `set -o pipefail; cv -status | head`, status: 141},
		{name: "failed test", src: `go test ./...`, says: "--- FAIL: TestX\nFAIL\n", status: 1},
		{name: "missing pattern", src: `grep -q needle ` + doc, status: 1},
		{name: "a refusal printed before this program", src: `grep -q needle ` + doc, status: 1, before: eperm},
	} {
		var read func() string
		res := interpret(t, w, w.projA, c.src, false, func(o *Options) {
			o.Exec = programSays(c.says, c.status)
			read = toFile(t, o)
			io.WriteString(o.Stderr, c.before)
		})
		if res.status != int(c.status) || strings.Contains(read(), "safesh: note") {
			t.Errorf("%s: status %d, stderr:\n%s", c.name, res.status, read())
		}
	}
	// Output that went where it cannot be read back is no evidence.
	res := interpret(t, w, w.projA, `touch x`, false, func(o *Options) { o.Exec = programSays(eperm, 1) })
	if strings.Contains(res.stderr, "safesh: note") {
		t.Errorf("a note with nothing to read back:\n%s", res.stderr)
	}
}
