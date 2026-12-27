// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/marcelocantos/doit/internal/safesh"
)

// fixture points the command at a policy file of the test's own and
// records what it would have run. Nothing is started.
type fixture struct {
	dir                 string
	passed, interpreted []string
	passedEnv           []string
}

func setup(t *testing.T, policy string) *fixture {
	t.Helper()
	// Outside every folder the test's folder list lets commands write.
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"folders.yaml": folders, "policy.yaml": policy} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f := &fixture{dir: dir}
	oldFile, oldPass, oldRun, oldMark := filesRoot, passThrough, runShell, markAnswers
	oldInside, oldOwn := insideGuard, ownAnswers
	// The same answers wherever the tests run, in a sandbox or not.
	insideGuard = func() bool { return false }
	filesRoot = dir
	markAnswers = func(string, string) (string, error) { return "EPERM EACCES", nil }
	passThrough = func(command string, env []string) error {
		f.passed, f.passedEnv = append(f.passed, command), env
		return nil
	}
	runShell = func(_ context.Context, src string, o safesh.Options) int {
		f.interpreted = append(f.interpreted, src)
		return 0
	}
	t.Cleanup(func() {
		filesRoot, passThrough, runShell, markAnswers = oldFile, oldPass, oldRun, oldMark
		insideGuard, ownAnswers = oldInside, oldOwn
	})
	return f
}

const hook = `python3 ~/.claude/hooks/house-rules.py`

const folders = "version: 1\ntemp: [/nonexistent/safesh-test-tmp]\n"

const policy = `version: 1
log: /nonexistent/safesh-test-log/safesh.jsonl
passthrough:
  - command: python3 ~/.claude/hooks/house-rules.py
    reason: house rules hook
`

// The harness's start with the listed command, whole, goes to the system
// shell. The same words from a nested shell, wrapped as an agent's
// command is, or by any other route are interpreted and guarded.
func TestOnlyTheHarnessStartPassesThrough(t *testing.T) {
	wrapped := `source /x/snapshot.sh 2>/dev/null || true && eval '` + hook + `' < /dev/null && pwd -P >| /tmp/claude-03b0-cwd`
	cases := []struct {
		argv []string
		pass bool
	}{
		{[]string{"safesh", "--prefix", hook}, true},
		{[]string{"/opt/x/safesh-prefix", hook}, true},
		{[]string{"safesh", safesh.NestedFlag, "--prefix", hook}, false},
		{[]string{"/opt/x/safesh-prefix", safesh.NestedFlag, "--prefix", hook}, false},
		{[]string{"safesh", "--prefix", wrapped}, false},
		{[]string{"safesh", "--prefix", hook + " "}, false},
		{[]string{"safesh", "-c", hook}, false},
		{[]string{"safesh", "--prefix", "echo hi"}, false},
	}
	for _, c := range cases {
		f := setup(t, policy)
		run(c.argv)
		if pass := len(f.passed) == 1; pass != c.pass {
			t.Errorf("%q: passed through = %v, want %v", c.argv, pass, c.pass)
		}
		if !c.pass && len(f.interpreted) != 1 {
			t.Errorf("%q: interpreted %q, want the command once", c.argv, f.interpreted)
		}
		if c.pass && (f.passed[0] != hook || len(f.interpreted) != 0) {
			t.Errorf("%q: passed %q, interpreted %q", c.argv, f.passed, f.interpreted)
		}
	}
}

// Finding 4: under the launcher safesh is started by the name
// safesh-prefix, which takes the command as its one word. A shell that
// command starts is safesh again with bash's own arguments, and they
// must be read as bash's, whatever name the binary was reached by.
func TestNestedShellsUnderTheLauncherName(t *testing.T) {
	script := filepath.Join(t.TempDir(), "build.sh")
	os.WriteFile(script, []byte("echo from-script\n"), 0o644)
	cases := []struct {
		argv []string
		want string
	}{
		{[]string{"/opt/x/safesh-prefix", safesh.NestedFlag, "-c", "echo hi"}, "echo hi"},
		{[]string{"/opt/x/safesh-prefix", safesh.NestedFlag, "-lc", "echo hi", "name", "arg"}, "echo hi"},
		{[]string{"/opt/x/safesh-prefix", safesh.NestedFlag, script}, "echo from-script\n"},
		{[]string{"/opt/x/safesh-prefix", "echo hi"}, "echo hi"},
	}
	for _, c := range cases {
		f := setup(t, policy)
		if status := run(c.argv); status != 0 || len(f.interpreted) != 1 || f.interpreted[0] != c.want {
			t.Errorf("%q: status %d, interpreted %q, want %q", c.argv, status, f.interpreted, c.want)
		}
	}
}

// Finding 9: what passes through gets the scrubbed environment.
func TestPassThroughGetsTheFixedPath(t *testing.T) {
	f := setup(t, policy)
	t.Setenv("BASH_ENV", "/tmp/evil.sh")
	t.Setenv("PATH", "/tmp/evil:/usr/bin")
	run([]string{"safesh", "--prefix", hook})
	if len(f.passed) != 1 {
		t.Fatalf("passed %q", f.passed)
	}
	for _, kv := range f.passedEnv {
		if kv == "BASH_ENV=/tmp/evil.sh" || kv == "PATH=/tmp/evil:/usr/bin" {
			t.Errorf("a pass-through command inherited %s", kv)
		}
	}
	if f.passedEnv[0] != "PATH="+safesh.PassThroughPath {
		t.Errorf("pass-through PATH: %q", f.passedEnv[0])
	}
}

// A policy file with a fault stops everything: no command is
// interpreted, none passes through, and the status is the refusal's.
func TestFaultyPolicyRunsNothing(t *testing.T) {
	for _, argv := range [][]string{{"safesh", "-c", "echo hi"}, {"safesh", "--prefix", hook}, {"safesh", "--explain"}} {
		f := setup(t, policy+"surprise: true\n")
		if status := run(argv); status != safesh.RefusedStatus {
			t.Errorf("%q: status %d, want %d", argv, status, safesh.RefusedStatus)
		}
		if len(f.passed)+len(f.interpreted) != 0 {
			t.Errorf("%q: ran %q %q under a faulty policy", argv, f.passed, f.interpreted)
		}
	}
}

// Neither a variable nor a flag moves the policy file: both are within
// reach of an agent's command.
func TestEnvironmentAndFlagsDoNotChooseThePolicy(t *testing.T) {
	f := setup(t, policy)
	// A whole home of the agent's own making, with its own files.
	fake := t.TempDir()
	other := filepath.Join(fake, ".config", "safesh", "policy.yaml")
	os.MkdirAll(filepath.Dir(other), 0o700)
	os.WriteFile(other, []byte("version: 1\nlog: /nonexistent/l\npassthrough: [{command: 'echo mine'}]\n"), 0o600)
	t.Setenv("HOME", fake)
	t.Setenv("SAFESH_POLICY", other)
	t.Setenv("SAFESH_LOG", filepath.Join(t.TempDir(), "log"))
	run([]string{"safesh", "--prefix", "echo mine"})
	run([]string{"safesh", "--policy", other, "--prefix", "echo mine"})
	if len(f.passed) != 0 {
		t.Errorf("a policy chosen by the environment or a flag was used: %q", f.passed)
	}
}

// A grant comes from the owner's or the Overseer's own shell. Asked for
// by a shell that a command started, it is refused and nothing is
// written.
func TestACommandCannotGrantItself(t *testing.T) {
	f := setup(t, policy)
	target := filepath.Join(t.TempDir(), "dotfile")
	ask := []string{"--grant", "--path", target, "--minutes", "30", "--reason", "need it", "--by", "owner"}
	if status := run(append([]string{"safesh", safesh.NestedFlag}, ask...)); status != safesh.RefusedStatus {
		t.Errorf("a nested shell asking for a grant: status %d", status)
	}
	if entries, _ := os.ReadDir(filepath.Join(f.dir, "grants")); len(entries) != 0 {
		t.Fatalf("a nested shell wrote a grant: %d files", len(entries))
	}
	// The same words from the owner's shell give it, and take it back.
	if status := run(append([]string{"safesh"}, ask...)); status != 0 {
		t.Fatalf("the owner's grant: status %d", status)
	}
	if entries, _ := os.ReadDir(filepath.Join(f.dir, "grants")); len(entries) != 1 {
		t.Fatalf("the owner's grant wrote %d files", len(entries))
	}
	if status := run([]string{"safesh", safesh.NestedFlag, "--revoke", "--path", target}); status != safesh.RefusedStatus {
		t.Errorf("a nested shell revoking: status %d", status)
	}
	if status := run([]string{"safesh", "--revoke", "--path", target}); status != 0 {
		t.Errorf("the owner's revoke: status %d", status)
	}
	if entries, _ := os.ReadDir(filepath.Join(f.dir, "grants")); len(entries) != 0 {
		t.Errorf("revoke left %d files", len(entries))
	}
}

// `safesh --check` asks the kernel, inside the guard's own profile,
// whether the guard carries the mark cv looks for. Any other answer is a
// fault, status 3, on which the launcher starts no session: a job
// submitted from under such a guard would run outside it.
func TestCheckFailsWhenTheGuardIsNotMarked(t *testing.T) {
	// Nothing in this policy for --check to warn about but the mark.
	setup(t, "version: 1\nlog: /nonexistent/safesh-test-log/safesh.jsonl\n")
	var profiles []string
	for answer, want := range map[string]int{
		"EPERM EACCES":  0,
		"EPERM created": 0,                // root
		"EPERM EPERM":   checkFaultStatus, // the profile lacks the mark
		"EACCES EACCES": checkFaultStatus, // the profile denies no write there
		"":              checkFaultStatus, // the question could not be put
	} {
		markAnswers = func(profile, _ string) (string, error) {
			profiles = append(profiles, profile)
			return answer, nil
		}
		if got := run([]string{"safesh", "--check"}); got != want {
			t.Errorf("answers %q: --check returned %d, want %d", answer, got, want)
		}
	}
	for _, profile := range profiles {
		if !strings.Contains(profile, safesh.GuardMark) {
			t.Errorf("--check asked inside a profile without the mark:\n%s", profile)
		}
	}
}

// Inside a sandbox safesh applies no guard of its own, so the mark test
// cannot be put to one. That is a fault unless the sandbox is safesh's
// own guard, which the kernel says of this very process.
func TestCheckInsideASandbox(t *testing.T) {
	setup(t, "version: 1\nlog: /nonexistent/safesh-test-log/safesh.jsonl\n")
	insideGuard = func() bool { return true }
	markAnswers = func(string, string) (string, error) {
		t.Error("a sandbox cannot be applied inside another")
		return "", nil
	}
	for _, c := range []struct {
		probe, mark string
		want        int
	}{
		{"EPERM", "EACCES", 0},                 // safesh's guard
		{"EPERM", "EPERM", checkFaultStatus},   // some other sandbox
		{"EACCES", "EACCES", checkFaultStatus}, // contradicts insideGuard: not known to be safesh's
	} {
		ownAnswers = func() (string, string) { return c.probe, c.mark }
		if got := run([]string{"safesh", "--check"}); got != c.want {
			t.Errorf("answers %s %s: --check returned %d, want %d", c.probe, c.mark, got, c.want)
		}
	}
}

// The launcher starts Claude Code after a clean check or one with
// warnings, and not after a fault. The safesh here is a stand-in that
// only reports a status, so this runs in any sandbox.
func TestLauncherStartsNothingOnAFault(t *testing.T) {
	launcher, err := os.ReadFile("claude-safesh")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		status string
		start  bool
	}{{"0", true}, {"1", true}, {"2", false}, {strconv.Itoa(checkFaultStatus), false}} {
		bin := t.TempDir()
		for name, text := range map[string]string{
			"claude-safesh": string(launcher),
			"safesh":        "#!/bin/sh\necho 'fault: the guard is not marked'\nexit " + c.status + "\n",
			"claude":        "#!/bin/sh\necho started\n",
		} {
			if err := os.WriteFile(filepath.Join(bin, name), []byte(text), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink("safesh", filepath.Join(bin, safesh.PrefixName)); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("/bin/sh", filepath.Join(bin, "claude-safesh"))
		cmd.Env = []string{"PATH=/usr/bin:/bin", "SAFESH_CLAUDE=" + filepath.Join(bin, "claude")}
		var out, errs bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errs
		err := cmd.Run()
		if started := out.String() == "started\n"; started != c.start {
			t.Errorf("check status %s: started = %v, want %v\n%s", c.status, started, c.start, errs.String())
		}
		if !c.start {
			if cmd.ProcessState.ExitCode() != 126 || !strings.Contains(errs.String(), "fault: the guard is not marked") {
				t.Errorf("check status %s: %v, want exit 126 and the reason\n%s", c.status, err, errs.String())
			}
		}
	}
}
