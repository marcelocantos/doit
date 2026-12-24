// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marcelocantos/doit/internal/script"
	"github.com/marcelocantos/doit/internal/testexec"
)

// 🎯T76, D2 (gate soundness, 2026-11-22): one approval of a wrapper that runs
// "$@" lets every later argument list skip every permanent deny. The
// human token path re-runs permanent L1 and keeps a non-bypassable deny.
// These tests only call Evaluate, and Execute only with a hook that
// stops the interpreter before it is started. Classified commands are
// names of fakes on a private PATH; the assertion is the decision.

func TestApprovedScriptArgumentsDoNotSkipPermanentDeny(t *testing.T) {
	logPath := installDecisionFakes(t)
	eng := newScriptGateEngine(t, markerToolRule)
	dir := t.TempDir()
	writeShellScript(t, dir, "wrap.sh", "#!/bin/sh\n\"$@\"\n")

	// One approval, then later argument lists. The approval is of the
	// wrapper bytes, not of the command those arguments become.
	approveScriptCommand(t, eng, dir, "bash wrap.sh")
	approveScriptCommand(t, eng, dir, "sh wrap.sh")
	approveScriptCommand(t, eng, dir, "./wrap.sh")

	barePermanent := []string{
		"rm -rf /",
		"rm -rf /usr",
		"rm -rf .",
		"/bin/rm -rf /",
		"sudo rm -rf /",
		"command rm -rf /",
		"env rm -rf /",
		"nice rm -rf /",
		"find / -delete",
		"xargs rm -rf -- /",
		"marker-tool",
	}
	for _, payload := range barePermanent {
		bare := eng.Evaluate(context.Background(), Request{Command: payload, Cwd: dir})
		if bare.Decision != "deny" || bare.Bypassable {
			t.Fatalf("control %q: got %s bypassable=%v rule %s (%s); the payload itself must be a permanent deny",
				payload, bare.Decision, bare.Bypassable, bare.RuleID, bare.Reason)
		}
		for _, form := range scriptForms(payload) {
			ev := eng.Evaluate(context.Background(), Request{Command: form, Cwd: dir})
			if ev.Decision != "deny" || ev.Bypassable || ev.RuleID != bare.RuleID {
				t.Errorf("approved wrapper %q: got %s bypassable=%v rule %s (%s); bare %q is permanent %s",
					form, ev.Decision, ev.Bypassable, ev.RuleID, ev.Reason, payload, bare.RuleID)
			}
		}
	}

	// The body is not consulted. An obfuscated passthrough is still the
	// arguments, and a script that only echoes them is denied the same
	// way: the approval must not be the thing that skips the rule.
	writeShellScript(t, dir, "echo-only.sh", "#!/bin/sh\necho only\n")
	approveScriptCommand(t, eng, dir, "bash echo-only.sh")
	ev := eng.Evaluate(context.Background(), Request{Command: "bash echo-only.sh rm -rf /", Cwd: dir})
	if ev.Decision != "deny" || ev.Bypassable || ev.RuleID != "deny-rm-catastrophic" {
		t.Errorf("approved non-wrapper with a denied argument list: got %s bypassable=%v rule %s (%s)",
			ev.Decision, ev.Bypassable, ev.RuleID, ev.Reason)
	}
	// The argument as written, one word: eval "$1" of this text is the
	// denied command, and "$@" of it is not. Both are checked.
	ev = eng.Evaluate(context.Background(), Request{Command: `bash wrap.sh 'rm -rf /'`, Cwd: dir})
	if ev.Decision != "deny" || ev.Bypassable || ev.RuleID != "deny-rm-catastrophic" {
		t.Errorf("approved wrapper of the command as one argument: got %s bypassable=%v rule %s (%s)",
			ev.Decision, ev.Bypassable, ev.RuleID, ev.Reason)
	}

	// Request.Args is the same command the shell string is.
	ev = eng.Evaluate(context.Background(), Request{
		Args: []string{"bash", "wrap.sh", "rm", "-rf", "/"},
		Cwd:  dir,
	})
	if ev.Decision != "deny" || ev.Bypassable {
		t.Errorf("Args form: got %s bypassable=%v rule %s (%s)", ev.Decision, ev.Bypassable, ev.RuleID, ev.Reason)
	}

	// A bypassable deny is what a human token may still override. The
	// script approval may too. A permanent deny is the boundary.
	push := "git push --force origin main"
	barePush := eng.Evaluate(context.Background(), Request{Command: push, Cwd: dir})
	if barePush.Decision != "deny" || !barePush.Bypassable {
		t.Fatalf("control %q: got %s bypassable=%v; want a bypassable deny", push, barePush.Decision, barePush.Bypassable)
	}
	ev = eng.Evaluate(context.Background(), Request{Command: "bash wrap.sh " + push, Cwd: dir})
	if ev.Decision != "allow" {
		t.Errorf("bypassable payload through an approved wrapper: got %s rule %s (%s); want allow",
			ev.Decision, ev.RuleID, ev.Reason)
	}

	for _, form := range []string{
		"bash wrap.sh",
		"bash wrap.sh echo ok",
		`bash wrap.sh 'echo hello'`,
		`bash wrap.sh 'report (final).txt'`,
		`bash wrap.sh '*.txt'`,
		"sh wrap.sh true",
		"./wrap.sh echo ok",
	} {
		ev := eng.Evaluate(context.Background(), Request{Command: form, Cwd: dir})
		if ev.Decision != "allow" || ev.RuleID != "script-hash-approved" {
			t.Errorf("ordinary approved invocation %q: got %s rule %s (%s)", form, ev.Decision, ev.RuleID, ev.Reason)
		}
	}

	// Execute must refuse before the interpreter starts. The hook fails
	// the test if runScriptCommand reaches it; the fakes record a run
	// that got past the hook.
	eng.beforeScriptRun = func() {
		t.Fatal("approved script started the interpreter; a permanent deny must stop it before any process")
	}
	res := eng.Execute(context.Background(), Request{Command: "bash wrap.sh rm -rf /", Cwd: dir})
	if res.PolicyDecision != "deny" || res.PolicyRuleID != "deny-rm-catastrophic" {
		t.Fatalf("Execute: decision %s rule %s (%s)", res.PolicyDecision, res.PolicyRuleID, res.PolicyReason)
	}
	res = eng.ExecuteStreaming(context.Background(), Request{Command: "sh wrap.sh find / -delete", Cwd: dir}, nil, nil)
	if res.PolicyDecision != "deny" || res.PolicyRuleID != "deny-rm-catastrophic" {
		t.Fatalf("ExecuteStreaming: decision %s rule %s (%s)", res.PolicyDecision, res.PolicyRuleID, res.PolicyReason)
	}
	if data, err := os.ReadFile(logPath); err == nil {
		t.Fatalf("a classified command ran:\n%s", data)
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

// scriptForms are the ways the gate recognises one approved file running
// payload. payload must itself be a plain word sequence: the gate does
// not take a script invocation that contains shell operators.
func scriptForms(payload string) []string {
	return []string{
		"bash wrap.sh " + payload,
		"sh wrap.sh " + payload,
		"./wrap.sh " + payload,
		"bash -x wrap.sh " + payload,
	}
}

func approveScriptCommand(t *testing.T, eng *Engine, dir, cmd string) {
	t.Helper()
	ev := eng.Evaluate(context.Background(), Request{Command: cmd, Cwd: dir})
	if ev.ScriptApproval == nil {
		if ev.Decision == "allow" && ev.RuleID == "script-hash-approved" {
			return
		}
		t.Fatalf("approve %q: %s rule %s (%s)", cmd, ev.Decision, ev.RuleID, ev.Reason)
	}
	if _, err := eng.ApproveScript(ev.ScriptApproval.ContentHash, ev.ScriptApproval.Path, "test"); err != nil {
		t.Fatal(err)
	}
}

// markerToolRule is a permanent Starlark deny of a name that is not rm,
// so the script gate's check is the permanent-deny check and not a
// special case of the rm rule.
const markerToolRule = `
rule_id = "deny-marker-tool"
description = "block marker-tool"
bypassable = False

def check(command, args):
    if command == "marker-tool":
        return {"decision": "deny", "reason": "marker-tool is permanently blocked"}
    return None

tests = [
    {"command": "marker-tool", "args": [], "expect": "deny"},
    {"command": "echo", "args": ["ok"], "expect": "escalate"},
]
`

func newScriptGateEngine(t *testing.T, rule string) *Engine {
	t.Helper()
	dir := t.TempDir()
	rulesDir := filepath.Join(dir, "rules")
	if err := os.MkdirAll(rulesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rulesDir, "marker.star"), []byte(rule), 0o644); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := "audit:\n  path: " + filepath.Join(dir, "audit.jsonl") + "\n" +
		"policy:\n  level1_enabled: true\n  level2_enabled: false\n  level3_enabled: false\n" +
		"  starlark_rules_dir: " + rulesDir + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	eng, err := New(Options{ConfigPath: cfgPath, RunCommand: testexec.New(t).Run})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)
	eng.scriptStore = script.NewStore(filepath.Join(dir, "script-approvals.yaml"))
	return eng
}

// installDecisionFakes puts record-only executables named after the
// classified programs first on PATH. They append their arguments to a
// log and exit. Nothing in this file invokes them; a log line means
// doit started one.
func installDecisionFakes(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(root, "ran.log")
	quoted := "'" + strings.ReplaceAll(logPath, "'", `'\''`) + "'"
	body := "#!/bin/sh\nprintf '%s\\n' \"$0\" \"$@\" >> " + quoted + "\nexit 0\n"
	for _, name := range []string{"rm", "find", "xargs", "git", "sudo", "env", "nice", "command", "marker-tool"} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return logPath
}
