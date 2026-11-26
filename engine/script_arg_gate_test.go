// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Fable's read of eff03fa (D2, 🎯T76): the argument check runs permanent
// L1 on the joined words and never re-enters the script gate, so a
// suffix — a nested interpreter, the words after shift, the words after
// exec's "--", a sourced file — is an allow. Decisions only. The hook
// fails the test if an interpreter starts, and the classified names are
// fakes on a private PATH.

func TestArgumentCommandReappliesScriptGate(t *testing.T) {
	logPath := installDecisionFakes(t)
	eng := newScriptGateEngine(t, markerToolRule)
	eng.beforeScriptRun = func() {
		t.Fatal("an interpreter started; the argument gate must refuse before any process")
	}
	dir := t.TempDir()
	approveFableScripts(t, eng, dir)

	// A nested approved wrapper is the same command the outer one was
	// approved to run. Safe arguments stay an approval.
	if ev := evalAt(eng, dir, "bash wrap.sh bash wrap.sh echo ok"); ev.Decision != "allow" || ev.RuleID != "script-hash-approved" {
		t.Fatalf("nested safe wrapper: %s %s (%s)", ev.Decision, ev.RuleID, ev.Reason)
	}

	deny := []struct{ cmd, rule string }{
		{"bash wrap.sh bash wrap.sh rm -rf /", "deny-rm-catastrophic"},
		{"bash wrap.sh ./wrap.sh rm -rf /", "deny-rm-catastrophic"},
		{"bash wrap.sh sh wrap.sh rm -rf /", "deny-rm-catastrophic"},
		{"./wrap.sh ./wrap.sh rm -rf /", "deny-rm-catastrophic"},
		{"bash wrap.sh bash wrap.sh marker-tool", "deny-marker-tool"},
		{"bash wrap.sh bash -x wrap.sh find / -delete", "deny-rm-catastrophic"},
		{"bash wrap.sh zsh wrap.sh sudo rm -rf /", "deny-rm-catastrophic"},
		{"bash wrap.sh bash -c 'bash wrap.sh rm -rf /'", "script-hash-error"},
		{"bash wrap.sh bash -c 'echo ok'", "script-hash-error"},
		{"bash shiftw.sh x rm -rf /", "deny-rm-catastrophic"},
		{"bash shiftw.sh x marker-tool", "deny-marker-tool"},
		{"bash execw.sh -- rm -rf /", "deny-rm-catastrophic"},
		{"bash execw.sh -a x rm -rf /", "deny-rm-catastrophic"},
		// Every suffix is a candidate command. "--" is not special to
		// "$@", so this row is a deny too; the body is not consulted.
		{"bash wrap.sh -- rm -rf /", "deny-rm-catastrophic"},
	}
	for _, row := range deny {
		ev := evalAt(eng, dir, row.cmd)
		if ev.Decision != "deny" || ev.Bypassable || ev.RuleID != row.rule {
			t.Errorf("%s: got %s bypassable=%v rule %s (%s); want deny %s",
				row.cmd, ev.Decision, ev.Bypassable, ev.RuleID, ev.Reason, row.rule)
		}
	}

	// An argument command that is itself an unapproved script is the
	// gate's own pending result, not an allow from the outer approval.
	for _, cmd := range []string{
		"bash wrap.sh bash never-approved.sh",
		"bash wrap.sh . ./never-approved.sh",
		"bash wrap.sh source never-approved.sh",
	} {
		ev := evalAt(eng, dir, cmd)
		if ev.Decision != "escalate" || !ev.Bypassable || ev.RuleID != "script-hash-pending" || ev.ScriptApproval == nil {
			t.Errorf("%s: got %s bypassable=%v rule %s approval=%v (%s); want pending escalate",
				cmd, ev.Decision, ev.Bypassable, ev.RuleID, ev.ScriptApproval != nil, ev.Reason)
			continue
		}
		if filepath.Base(ev.ScriptApproval.Path) != "never-approved.sh" {
			t.Errorf("%s: approval path %s, want never-approved.sh", cmd, ev.ScriptApproval.Path)
		}
	}

	// The direct form is unchanged: an unapproved script escalates
	// before its arguments are judged.
	ev := evalAt(eng, dir, "bash never-approved.sh rm -rf /")
	if ev.Decision != "escalate" || ev.RuleID != "script-hash-pending" {
		t.Errorf("unapproved outer: %s %s (%s)", ev.Decision, ev.RuleID, ev.Reason)
	}

	res := eng.Execute(context.Background(), Request{Command: "bash wrap.sh bash wrap.sh rm -rf /", Cwd: dir})
	if res.PolicyDecision != "deny" || res.PolicyRuleID != "deny-rm-catastrophic" {
		t.Fatalf("Execute nested: %s %s (%s)", res.PolicyDecision, res.PolicyRuleID, res.PolicyReason)
	}
	var out, errb bytes.Buffer
	res = eng.ExecuteStreaming(context.Background(), Request{Command: "bash shiftw.sh x marker-tool", Cwd: dir}, &out, &errb)
	if res.PolicyDecision != "deny" || res.PolicyRuleID != "deny-marker-tool" {
		t.Fatalf("ExecuteStreaming shift: %s %s (%s)", res.PolicyDecision, res.PolicyRuleID, res.PolicyReason)
	}
	res = eng.Execute(context.Background(), Request{Command: "bash wrap.sh . ./never-approved.sh", Cwd: dir})
	if res.PolicyDecision != "escalate" || res.PolicyRuleID != "script-hash-pending" {
		t.Fatalf("Execute source: %s %s (%s)", res.PolicyDecision, res.PolicyRuleID, res.PolicyReason)
	}
	if data, err := os.ReadFile(logPath); err == nil {
		t.Fatalf("a classified command ran:\n%s", data)
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

// The per-argument text reading parses one blank-containing argument as
// shell. Unknown words there are 🎯T69's class, which the owner has not
// accepted, and they turn ordinary echo-script invocations into
// permanent denies. A literal permanent deny in that text still stands,
// as does a permanent deny of the argument vector itself.
func TestArgumentTextDropsUnknownWordDenies(t *testing.T) {
	installDecisionFakes(t)
	eng := newScriptGateEngine(t, markerToolRule)
	eng.beforeScriptRun = func() { t.Fatal("an interpreter started") }
	dir := t.TempDir()
	approveFableScripts(t, eng, dir)

	allow := []string{
		"bash echo.sh",
		"bash echo.sh release",
		"bash echo.sh .",
		"bash echo.sh /",
		"bash echo.sh 'hello world'",
		"bash echo.sh 'if x'",
		"bash echo.sh 'report (final).txt'",
		`bash echo.sh awk '$1 == 2 {print $2}' data.txt`,
		`bash echo.sh awk '{print $1}' data.txt`,
		`bash echo.sh -m '$VERSION released'`,
		`bash echo.sh '$5 off coupon'`,
		`bash echo.sh '$(date) report'`,
		"bash echo.sh '`date` report'",
		`bash echo.sh '* is a glob'`,
		`bash echo.sh '~ is home'`,
		`bash echo.sh '$CC -c main.c'`,
		`bash echo.sh 'rm -rf $TMPDIR/x'`,
		`bash echo.sh 'rm -rf build'`,
		`bash echo.sh 'alias ll=ls -la'`,
		`bash echo.sh 'alias ll="ls -la"; ll'`,
		`bash echo.sh 'PS4=$(date) make'`,
		// The same reading, on a wrapper: unknown-word text is not a
		// permanent deny. A literal protected path beside it still is.
		"bash wrap.sh 'rm -rf $HOME'",
		"bash eval1.sh 'rm -rf $HOME'",
	}
	for _, cmd := range allow {
		ev := evalAt(eng, dir, cmd)
		if ev.Decision != "allow" || ev.RuleID != "script-hash-approved" {
			t.Errorf("%s: got %s rule %s (%s); want allow", cmd, ev.Decision, ev.RuleID, ev.Reason)
		}
	}

	// Literal command text is still the command. These six are the
	// false-positive class left for the owner: the body is not read, so
	// an echo-only script is judged like a wrapper.
	deny := []struct{ cmd, rule string }{
		{"bash wrap.sh 'rm -rf /'", "deny-rm-catastrophic"},
		{"bash wrap.sh 'rm -rf / $HOME'", "deny-rm-catastrophic"},
		{`bash echo.sh -m 'rm -rf / is denied through wrappers'`, "deny-rm-catastrophic"},
		{`bash echo.sh -m 'time rm -rf / was blocked'`, "deny-rm-catastrophic"},
		{"bash echo.sh rm -rf /var/lib/apt/lists", "deny-rm-catastrophic"},
		{"bash echo.sh rm -r .", "deny-rm-catastrophic"},
		{"bash echo.sh marker-tool", "deny-marker-tool"},
		{"bash echo.sh 'marker-tool now'", "deny-marker-tool"},
	}
	for _, row := range deny {
		ev := evalAt(eng, dir, row.cmd)
		if ev.Decision != "deny" || ev.Bypassable || ev.RuleID != row.rule {
			t.Errorf("%s: got %s bypassable=%v rule %s (%s); want deny %s",
				row.cmd, ev.Decision, ev.Bypassable, ev.RuleID, ev.Reason, row.rule)
		}
	}
}

// bash -l and bash -k used to share the approval of bash wrap.sh,
// because checkOption accepted every letter that does not take an
// argument. The smallest fix refuses every flag except -e -u -x -v -n.
func TestLoginAndKeywordOptionsDoNotShareScriptApproval(t *testing.T) {
	installDecisionFakes(t)
	eng := newScriptGateEngine(t, markerToolRule)
	eng.beforeScriptRun = func() { t.Fatal("an interpreter started") }
	dir := t.TempDir()
	writeShellScript(t, dir, "wrap.sh", "#!/bin/sh\n\"$@\"\n")
	approveScriptCommand(t, eng, dir, "bash wrap.sh")
	approveScriptCommand(t, eng, dir, "zsh wrap.sh")

	for _, cmd := range []string{
		"bash -x wrap.sh echo ok",
		"bash -eux wrap.sh echo ok",
		"bash -e -u -x -v -n wrap.sh echo ok",
		"bash -n wrap.sh echo ok",
	} {
		ev := evalAt(eng, dir, cmd)
		if ev.Decision != "allow" || ev.RuleID != "script-hash-approved" {
			t.Errorf("%s: got %s rule %s (%s); want allow", cmd, ev.Decision, ev.RuleID, ev.Reason)
		}
	}
	for _, cmd := range []string{
		"bash -l wrap.sh echo ok",
		"bash -k wrap.sh echo ok",
		"bash -a wrap.sh echo ok",
		"zsh -y wrap.sh echo ok",
		"bash -l wrap.sh rm -rf /",
		"bash -k wrap.sh rm -rf /",
	} {
		ev := evalAt(eng, dir, cmd)
		if ev.Decision != "deny" || ev.Bypassable || ev.RuleID != "script-hash-error" {
			t.Errorf("%s: got %s bypassable=%v rule %s (%s); want script-hash-error",
				cmd, ev.Decision, ev.Bypassable, ev.RuleID, ev.Reason)
		}
	}
}

func approveFableScripts(t *testing.T, eng *Engine, dir string) {
	t.Helper()
	bodies := map[string]string{
		"wrap.sh":    "#!/bin/sh\n\"$@\"\n",
		"unq.sh":     "#!/bin/sh\n$@\n",
		"evalall.sh": "#!/bin/sh\neval \"$@\"\n",
		"eval1.sh":   "#!/bin/sh\neval \"$1\"\n",
		"shc.sh":     "#!/bin/sh\nsh -c \"$*\"\n",
		"execw.sh":   "#!/bin/sh\nexec \"$@\"\n",
		"shiftw.sh":  "#!/bin/sh\nshift\n\"$@\"\n",
		"rm1.sh":     "#!/bin/sh\nrm -rf \"$1\"\n",
		"rmall.sh":   "#!/bin/sh\nrm -rf -- \"$@\"\n",
		"echo.sh":    "#!/bin/sh\necho only\n",
	}
	for name, body := range bodies {
		writeShellScript(t, dir, name, body)
		approveScriptCommand(t, eng, dir, "bash "+name)
	}
	for _, c := range []string{"sh wrap.sh", "zsh wrap.sh", "./wrap.sh"} {
		approveScriptCommand(t, eng, dir, c)
	}
	writeShellScript(t, dir, "never-approved.sh", "#!/bin/sh\necho never approved\n")
}

func evalAt(eng *Engine, dir, cmd string) *EvalResult {
	return eng.Evaluate(context.Background(), Request{Command: cmd, Cwd: dir})
}
