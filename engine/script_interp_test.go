// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marcelocantos/doit/internal/testexec"
)

// fakeInterpreter writes an executable named name in dir that records
// that it ran by creating marker.
func fakeInterpreter(t *testing.T, dir, name, marker string) {
	t.Helper()
	body := "#!/bin/sh\n: > '" + marker + "'\necho local-interpreter \"$@\"\n"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// approveOffered approves whatever script approval Evaluate offers for
// req, as the human approval step would. Returns false if none is
// offered.
func approveOffered(t *testing.T, eng *Engine, req Request) bool {
	t.Helper()
	ev := eng.Evaluate(context.Background(), req)
	if ev.ScriptApproval == nil || ev.ScriptApproval.InterpreterPath == "" {
		return false
	}
	if _, err := eng.ApproveScript(ev.ScriptApproval.ContentHash, ev.ScriptApproval.Path, "test"); err != nil {
		t.Fatal(err)
	}
	return true
}

// Defect hunt 2026-11-20 finding 3 (🎯T60): approving a script never lets
// a local program named bash, sh or zsh run it. Before the fix,
// `./bash ok.sh` ran the local ./bash with the approved bytes, decision
// allow / script-hash-matched.
func TestScriptGateNeverRunsALocalInterpreter(t *testing.T) {
	eng, _ := newTestEngineForScriptGate(t)
	dir := t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran-local-interpreter")
	writeShellScript(t, dir, "ok.sh", "echo approved-body\n")
	for _, name := range []string{"bash", "sh", "zsh"} {
		fakeInterpreter(t, dir, name, marker)
	}
	ctx := context.Background()
	for _, cmd := range []string{"./bash ok.sh", "./sh ok.sh", "./zsh ok.sh", filepath.Join(dir, "bash") + " ok.sh", "sub/../bash ok.sh"} {
		req := Request{Command: cmd, Cwd: dir}
		// Approve every script approval any spelling offers.
		approveOffered(t, eng, Request{Command: "bash ok.sh", Cwd: dir})
		approveOffered(t, eng, Request{Command: "sh ok.sh", Cwd: dir})
		approveOffered(t, eng, req)
		res := eng.Execute(ctx, req)
		if _, err := os.Stat(marker); err == nil {
			t.Fatalf("%q ran the local interpreter (decision %s, rule %s, stdout %q)", cmd, res.PolicyDecision, res.PolicyRuleID, res.Stdout)
		}
		if res.PolicyDecision == "allow" {
			t.Errorf("%q: allowed by %s", cmd, res.PolicyRuleID)
		}
	}
}

// A bare interpreter name is never resolved to a program the user could
// have written: a bash first on PATH in the working directory (or any
// directory not owned by root) is passed over, for an explicit
// interpreter and for a #!/usr/bin/env shebang, including when the
// request's own environment puts it first.
func TestScriptGateResolvesOnlyRootOwnedInterpreters(t *testing.T) {
	eng, _ := newTestEngineForScriptGate(t)
	dir := t.TempDir()
	bin := t.TempDir()
	marker := filepath.Join(t.TempDir(), "ran-planted-interpreter")
	for _, name := range []string{"bash", "sh"} {
		fakeInterpreter(t, bin, name, marker)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	writeShellScript(t, dir, "ok.sh", "echo approved-body\n")
	writeShellScript(t, dir, "direct.sh", "#!/usr/bin/env sh\necho approved-direct\n")
	eng.runCommandFn = testexec.Real(t,
		[]string{"bash", "-c", "echo approved-body\n", "ok.sh"},
		[]string{"sh", "-c", "echo approved-body\n", "ok.sh"},
		[]string{"sh", "-c", "#!/usr/bin/env sh\necho approved-direct\n", "./direct.sh"},
	)
	ctx := context.Background()
	for _, tc := range []struct{ cmd, want string }{
		{"bash ok.sh", "approved-body"},
		{"sh ok.sh", "approved-body"},
		{"./direct.sh", "approved-direct"},
	} {
		req := Request{Command: tc.cmd, Cwd: dir, Env: map[string]string{"PATH": bin + ":/usr/bin:/bin"}}
		if !approveOffered(t, eng, req) {
			t.Fatalf("%q: no script approval offered: %+v", tc.cmd, eng.Evaluate(ctx, req))
		}
		res := eng.Execute(ctx, req)
		if _, err := os.Stat(marker); err == nil {
			t.Fatalf("%q ran the planted interpreter: %q", tc.cmd, res.Stdout)
		}
		if res.ExitCode != 0 || !strings.Contains(res.Stdout, tc.want) {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", tc.cmd, res.ExitCode, res.Stdout, res.Stderr)
		}
	}
}

// An approval binds the interpreter as well as the bytes: approving
// `sh ok.sh` does not approve the same bytes for bash.
func TestScriptApprovalBindsTheInterpreter(t *testing.T) {
	eng, _ := newTestEngineForScriptGate(t)
	dir := t.TempDir()
	writeShellScript(t, dir, "ok.sh", "echo approved-body\n")
	ctx := context.Background()
	if !approveOffered(t, eng, Request{Command: "sh ok.sh", Cwd: dir}) {
		t.Fatal("no approval offered for sh ok.sh")
	}
	if ev := eng.Evaluate(ctx, Request{Command: "sh ok.sh", Cwd: dir}); ev.Decision != "allow" {
		t.Fatalf("sh ok.sh after approval: %s (%s)", ev.Decision, ev.Reason)
	}
	ev := eng.Evaluate(ctx, Request{Command: "bash ok.sh", Cwd: dir})
	if ev.Decision == "allow" {
		t.Fatalf("bash ok.sh ran on the approval given for sh")
	}
	if ev.ScriptApproval == nil || ev.ScriptApproval.InterpreterPath == "" {
		t.Fatalf("bash ok.sh: want a new approval naming the interpreter, got %+v", ev)
	}
}
