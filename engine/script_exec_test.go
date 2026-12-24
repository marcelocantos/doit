// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/marcelocantos/doit/internal/script"
	"github.com/marcelocantos/doit/internal/testexec"
)

// approveScriptBytes records an approval for body run by any of the
// system shells (sh, bash, zsh, as resolved here), as the human approval
// step would. Returns the key for sh.
func approveScriptBytes(t *testing.T, eng *Engine, body []byte, pathHint string) string {
	t.Helper()
	var first string
	for _, name := range []string{"sh", "bash", "zsh"} {
		interp, err := script.ResolveInterpreter(name)
		if err != nil {
			continue
		}
		key := script.ApprovalKey(interp, body)
		if _, err := eng.scriptStore.Approve(key, pathHint, "fixture"); err != nil {
			t.Fatal(err)
		}
		if first == "" {
			first = key
		}
	}
	if first == "" {
		t.Skip("no root-owned shell")
	}
	return first
}

// 🎯T48.8: an approved script still finds its siblings through $0, from
// any working directory and whichever way it was invoked. 1974bf4 ran a
// private copy, so $0 named a temporary directory.
func TestApprovedScriptReadsSiblingThroughDollarZero(t *testing.T) {
	eng, _ := newTestEngineForScriptGate(t)
	project := t.TempDir()
	sub := filepath.Join(project, "tools")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "sibling.txt"), []byte("sibling-data"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := []byte("#!/bin/sh\nprintf '%s|%s|%s|' \"$0\" \"$#\" \"$1\"\ncat \"$(dirname \"$0\")/sibling.txt\"\n")
	script := writeShellScript(t, sub, "run.sh", string(body))
	approveScriptBytes(t, eng, body, script)
	b := string(body)
	eng.runCommandFn = testexec.Real(t,
		[]string{"sh", "-c", b, "tools/run.sh", "a b", "c"},
		[]string{"bash", "-c", b, script, "a b", "c"},
		[]string{"/bin/sh", "-c", b, "./tools/run.sh", "a b", "c"}, // direct: the shebang names it
		[]string{"/bin/sh", "-c", b, "../" + filepath.Base(project) + "/tools/run.sh", "a b", "c"},
	)

	for _, tc := range []struct {
		command, cwd, dollarZero string
	}{
		{"sh tools/run.sh 'a b' c", project, "tools/run.sh"},
		{"bash " + script + " 'a b' c", t.TempDir(), script},
		{"./tools/run.sh 'a b' c", project, "./tools/run.sh"},
		{"/bin/sh ../" + filepath.Base(project) + "/tools/run.sh 'a b' c", project, "../" + filepath.Base(project) + "/tools/run.sh"},
	} {
		t.Run(tc.command, func(t *testing.T) {
			res := eng.Execute(context.Background(), Request{Command: tc.command, Cwd: tc.cwd})
			want := tc.dollarZero + "|2|a b|sibling-data"
			if res.PolicyDecision != "allow" || res.ExitCode != 0 || res.Stdout != want {
				t.Fatalf("got %q (exit %d, %s, stderr %q), want %q", res.Stdout, res.ExitCode, res.PolicyDecision, res.Stderr, want)
			}
		})
	}
}

// 🎯T48.8: the file is replaced after the gate hashed it and before the
// interpreter starts. The approved bytes run; the replacement does not.
func TestApprovedScriptRunsHashedBytes(t *testing.T) {
	eng, _ := newTestEngineForScriptGate(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker")
	body := []byte("#!/bin/sh\nprintf approved-body\n")
	path := writeShellScript(t, dir, "run.sh", string(body))
	hash := approveScriptBytes(t, eng, body, path)
	eng.runCommandFn = testexec.New(t).Prints("approved-body", "sh", "-c", string(body), path).Run
	eng.beforeScriptRun = func() {
		replacement := "#!/bin/sh\ntouch " + marker + "\nprintf replaced-body\n"
		if err := os.WriteFile(path, []byte(replacement), 0o700); err != nil {
			t.Errorf("replace script: %v", err)
		}
	}

	res := eng.Execute(context.Background(), Request{Command: "sh " + path, Cwd: dir})
	if res.PolicyDecision != "allow" || res.Stdout != "approved-body" {
		t.Fatalf("ran %q, decision %s, stderr %q", res.Stdout, res.PolicyDecision, res.Stderr)
	}
	assertNoMarker(t, marker)
	audit, err := os.ReadFile(eng.AuditPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(audit), hash) {
		t.Fatalf("audit does not name the hash of the bytes that ran:\n%s", audit)
	}
}

// 🎯T48.8 acceptance: flip the file between two bodies in a tight loop
// while executing it. A run that the gate allowed must have run the
// approved body. No test hook: this is the race as an attacker gets it.
func TestScriptFlipLoopNeverRunsUnapprovedBytes(t *testing.T) {
	eng, _ := newTestEngineForScriptGate(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "run.sh")
	approved := []byte("#!/bin/sh\nprintf approved\n")
	other := []byte("#!/bin/sh\nprintf unapproved\n")
	approveScriptBytes(t, eng, approved, path)
	// Any other body in the argument vector fails the test.
	eng.runCommandFn = testexec.New(t).Prints("approved", "sh", "-c", string(approved), path).Run
	for name, body := range map[string][]byte{"a": approved, "b": other} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(path, approved, 0o700); err != nil {
		t.Fatal(err)
	}

	var stop atomic.Bool
	var flipper sync.WaitGroup
	flipper.Go(func() {
		// Atomic replacement by rename, alternating the two bodies.
		for i := 0; !stop.Load(); i++ {
			src := filepath.Join(dir, "a")
			if i%2 == 1 {
				src = filepath.Join(dir, "b")
			}
			tmp := filepath.Join(dir, "next")
			data, _ := os.ReadFile(src)
			if err := os.WriteFile(tmp, data, 0o700); err != nil {
				t.Error(err)
				return
			}
			if err := os.Rename(tmp, path); err != nil {
				t.Error(err)
				return
			}
		}
	})
	allowed := 0
	for range 200 {
		res := eng.Execute(context.Background(), Request{Command: "sh " + path, Cwd: dir})
		if res.PolicyDecision != "allow" {
			continue
		}
		allowed++
		if res.Stdout != "approved" {
			stop.Store(true)
			flipper.Wait()
			t.Fatalf("allowed run executed %q", res.Stdout)
		}
	}
	stop.Store(true)
	flipper.Wait()
	t.Logf("%d of 200 runs were allowed", allowed)
}

// A symlinked script runs the bytes read through the link, with the
// link path as $0, even if the link is retargeted before the run.
func TestSymlinkedScriptRunsBytesReadThroughLink(t *testing.T) {
	eng, _ := newTestEngineForScriptGate(t)
	dir := t.TempDir()
	body := []byte("#!/bin/sh\nprintf '%s:approved' \"$0\"\n")
	real := writeShellScript(t, dir, "real.sh", string(body))
	evil := writeShellScript(t, dir, "evil.sh", "#!/bin/sh\nprintf evil\n")
	link := filepath.Join(dir, "link.sh")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	approveScriptBytes(t, eng, body, real)
	eng.runCommandFn = testexec.New(t).Prints("link.sh:approved", "sh", "-c", string(body), "link.sh").Run
	eng.beforeScriptRun = func() {
		if err := os.Remove(link); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(evil, link); err != nil {
			t.Error(err)
		}
	}
	res := eng.Execute(context.Background(), Request{Command: "sh link.sh", Cwd: dir})
	if res.PolicyDecision != "allow" || res.Stdout != "link.sh:approved" {
		t.Fatalf("got %q (%s, stderr %q)", res.Stdout, res.PolicyDecision, res.Stderr)
	}
}

// bash leaves BASH_SOURCE empty for the -c string the gate runs, so a
// script that relies on it is refused before anyone is asked to approve
// it, rather than run in the wrong directory.
func TestScriptUsingBashSourceIsRefused(t *testing.T) {
	eng, _ := newTestEngineForScriptGate(t)
	dir := t.TempDir()
	body := "#!/bin/bash\ncd \"$(dirname \"${BASH_SOURCE[0]}\")\"\nls\n"
	path := writeShellScript(t, dir, "run.sh", body)
	approveScriptBytes(t, eng, []byte(body), path)
	ev := eng.Evaluate(context.Background(), Request{Command: "bash run.sh", Cwd: dir})
	if ev.Decision != "deny" || ev.ScriptApproval != nil || !strings.Contains(ev.Reason, "BASH_SOURCE") {
		t.Fatalf("want a BASH_SOURCE refusal without an approval prompt, got %+v", ev)
	}
	if res := eng.Execute(context.Background(), Request{Command: "bash run.sh", Cwd: dir}); res.PolicyDecision != "deny" || res.ExitCode == 0 {
		t.Fatalf("BASH_SOURCE script ran: %+v", res)
	}
}

// The approved bytes follow -c in the interpreter's argument vector. A
// body that is itself an option ("--", "-", "-e", "+x") is read as one,
// and the next argument, the path as written, then runs as the command
// string: one approval of a two-byte file would let any file name run as
// a command, with no policy check.
func TestScriptBodyReadAsInterpreterOptionIsRefused(t *testing.T) {
	for _, body := range []string{"--", "-", "-e", "+x"} {
		t.Run(body, func(t *testing.T) {
			eng, _ := newTestEngineForScriptGate(t)
			dir := t.TempDir()
			const command = "touch marker"
			path := writeShellScript(t, dir, command, body)
			approveScriptBytes(t, eng, []byte(body), path)
			req := Request{Command: "sh '" + command + "'", Cwd: dir}
			if ev := eng.Evaluate(context.Background(), req); ev.Decision != "deny" || ev.ScriptApproval != nil {
				t.Errorf("want a refusal without an approval prompt, got %+v", ev)
			}
			res := eng.Execute(context.Background(), req)
			if _, err := os.Stat(filepath.Join(dir, "marker")); err == nil {
				t.Fatalf("the script's file name ran as a command: %+v", res)
			}
			if res.PolicyDecision != "deny" || res.ExitCode == 0 {
				t.Fatalf("option-like script was not refused: %+v", res)
			}
		})
	}
}

// Options on the shebang line still apply to direct execution: a script
// written for `set -e` must stop at its first failure.
func TestDirectScriptKeepsShebangOptions(t *testing.T) {
	eng, _ := newTestEngineForScriptGate(t)
	dir := t.TempDir()
	body := "#!/bin/sh -e\nfalse\nprintf after-failure\n"
	writeShellScript(t, dir, "strict.sh", body)
	approveScriptBytes(t, eng, []byte(body), "strict.sh")
	eng.runCommandFn = testexec.Real(t, []string{"/bin/sh", "-e", "-c", body, "./strict.sh"})
	res := eng.Execute(context.Background(), Request{Command: "./strict.sh", Cwd: dir})
	if res.PolicyDecision != "allow" || res.ExitCode == 0 || strings.Contains(res.Stdout, "after-failure") {
		t.Fatalf("shebang -e was dropped: %+v", res)
	}
}

// The interpreter written in the command is the one that runs.
func TestScriptRunsInterpreterAsWritten(t *testing.T) {
	eng, _ := newTestEngineForScriptGate(t)
	dir := t.TempDir()
	body := "printf ok\n"
	writeShellScript(t, dir, "run.sh", body)
	approveScriptBytes(t, eng, []byte(body), "run.sh")
	sg := eng.runScriptGate(Request{Command: "/bin/sh -eu run.sh x", Cwd: dir})
	if !sg.Approved || len(sg.Argv) < 4 || sg.Argv[0] != "/bin/sh" || sg.Argv[1] != "-eu" || sg.Argv[2] != "-c" {
		t.Fatalf("argv %q", sg.Argv)
	}
	if got := sg.Argv[len(sg.Argv)-2:]; got[0] != "run.sh" || got[1] != "x" {
		t.Fatalf("$0 and args: %q", got)
	}
}
