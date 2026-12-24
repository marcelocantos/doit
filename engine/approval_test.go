// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/marcelocantos/doit/internal/policy"
	"github.com/marcelocantos/doit/internal/testexec"
)

// 🎯T41: an L3 escalation must not hand the caller a token that approves
// the same command when replayed (ported from fix/doit-safety).
func TestEscalationCannotSelfApprove(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		eng := newTestEngineWithL3(t)
		eng.policyL3 = policy.NewLevel3(&mockSessionPrompter{response: `{"decision":"escalate","reasoning":"ask a human"}`})
		dir := t.TempDir()
		marker := filepath.Join(dir, "marker")
		req := Request{Command: "touch " + marker, Cwd: dir}
		var first *Result
		if streaming {
			first = eng.ExecuteStreaming(context.Background(), req, nil, nil)
		} else {
			first = eng.Execute(context.Background(), req)
		}
		if first.EscalateToken != "" {
			t.Errorf("streaming=%v: escalation returned authority %q", streaming, first.EscalateToken)
		}
		req.Approved = first.EscalateToken
		if replay := eng.Execute(context.Background(), req); replay.PolicyDecision == "allow" || replay.ExitCode == 0 {
			t.Errorf("streaming=%v: replayed escalation ran: %+v", streaming, replay)
		}
		assertNoMarker(t, marker)
	}
}

func TestHumanApprovalIsBoundToScope(t *testing.T) {
	eng := newTestEngine(t)
	fake := testexec.New(t).Prints("approved", testexec.Sh("printf approved")...)
	eng.runCommandFn = fake.Run
	dir := t.TempDir()
	req := Request{
		Command:        "printf approved",
		Cwd:            dir,
		Env:            map[string]string{"DOIT_SCOPE": "one"},
		TimeoutSeconds: 5,
	}
	token, err := eng.IssueHumanApproval(req)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, changed := range []Request{
		{Command: "printf approved; touch escaped", Cwd: dir, Env: req.Env, TimeoutSeconds: 5},
		{Command: "printf  approved", Cwd: dir, Env: req.Env, TimeoutSeconds: 5},
		{Command: req.Command, Cwd: t.TempDir(), Env: req.Env, TimeoutSeconds: 5},
		{Command: req.Command, Cwd: dir, Env: map[string]string{"DOIT_SCOPE": "two"}, TimeoutSeconds: 5},
		{Command: req.Command, Cwd: dir, Env: req.Env, TimeoutSeconds: 9},
	} {
		changed.Approved = token
		if res := eng.Execute(ctx, changed); res.PolicyDecision == "allow" || res.ExitCode == 0 {
			t.Fatalf("approval for %q ran %q: %+v", req.Command, changed.Command, res)
		}
	}
	assertNoMarker(t, filepath.Join(dir, "escaped"))
	req.Approved = token
	if res := eng.Execute(ctx, req); res.PolicyDecision != "allow" || res.Stdout != "approved" {
		t.Fatalf("matching approval did not run (mismatches must not spend it): %+v", res)
	}
	if res := eng.Execute(ctx, req); res.PolicyDecision != "deny" {
		t.Fatalf("approval ran twice: %+v", res)
	}
}

func TestIssuedTokenDoesNotExistInAnotherStore(t *testing.T) {
	scope := policy.TokenScope{Command: "printf approved", Cwd: t.TempDir()}
	first := policy.NewTokenStore(policy.DefaultTokenTTL)
	token, err := first.IssueHumanApproval(scope)
	if err != nil {
		t.Fatal(err)
	}
	second := policy.NewTokenStore(policy.DefaultTokenTTL)
	if _, err := second.Validate(token, scope); err == nil {
		t.Fatal("token validated in a store that did not issue it")
	}
}

// Concurrent requests carrying one approval run the command once.
func TestApprovalRunsOnceUnderConcurrency(t *testing.T) {
	eng := newTestEngine(t)
	dir := t.TempDir()
	req := Request{Command: "printf x >> runs", Cwd: dir}
	token, err := eng.IssueHumanApproval(req)
	if err != nil {
		t.Fatal(err)
	}
	req.Approved = token
	fake := testexec.New(t).Expect(testexec.Sh("printf x >> runs")...)
	eng.runCommandFn = fake.Run
	const callers = 16
	start := make(chan struct{})
	var wg sync.WaitGroup
	for range callers {
		wg.Go(func() {
			<-start
			eng.Execute(context.Background(), req)
		})
	}
	close(start)
	wg.Wait()
	if n := len(fake.Calls()); n != 1 {
		t.Fatalf("one approval ran %d times", n)
	}
}

// A human approval replaces escalation and bypassable rules, never a
// permanent deny. The old allow_once path re-ran L1 with --retry, which
// kept permanent rules; a token must not be weaker.
func TestApprovalDoesNotOverridePermanentDeny(t *testing.T) {
	eng := newTestEngine(t)
	dir := t.TempDir()
	keep := filepath.Join(dir, "keep")
	if err := os.WriteFile(keep, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	req := Request{Command: "rm -r -f *", Cwd: dir}
	token, err := eng.IssueHumanApproval(req)
	if err != nil {
		t.Fatal(err)
	}
	req.Approved = token
	if res := eng.Execute(context.Background(), req); res.PolicyDecision != "deny" || res.PolicyRuleID != "deny-rm-catastrophic" {
		t.Errorf("approval overrode the catastrophic-rm rule: %+v", res)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatalf("approved catastrophic rm ran: %v", err)
	}
}

// A bypassable config rule matches first, so the human is asked; a later
// permanent Starlark rule must still hold after the human says yes.
func TestApprovalKeepsLaterPermanentStarlarkDeny(t *testing.T) {
	dir := t.TempDir()
	rulesDir := filepath.Join(dir, "rules")
	if err := os.Mkdir(rulesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rule := `rule_id = "deny-touch-forbidden"
description = "Never create a file named forbidden"
bypassable = False

def check(command, args):
    if command != "touch":
        return None
    for arg in args:
        if arg.endswith("forbidden"):
            return {"decision": "deny", "reason": "forbidden name"}
    return None

tests = [
    {"command": "touch", "args": ["forbidden"], "expect": "deny"},
    {"command": "touch", "args": ["fine"], "expect": "escalate"},
]
`
	if err := os.WriteFile(filepath.Join(rulesDir, "forbidden.star"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := "audit:\n  path: " + filepath.Join(dir, "audit.jsonl") + "\n" +
		"rules:\n  touch:\n    reject_flags: [-a]\n" +
		"policy:\n  level1_enabled: true\n  level2_enabled: false\n  level3_enabled: false\n" +
		"  starlark_rules_dir: " + rulesDir + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	eng, err := New(Options{ConfigPath: cfgPath, RunCommand: testexec.New(t).Run})
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	target := filepath.Join(work, "forbidden")
	req := Request{Command: "touch -a " + target, Cwd: work}
	eval := eng.Evaluate(context.Background(), req)
	if eval.Decision != "deny" || !eval.Bypassable {
		t.Fatalf("fixture: want a bypassable config deny first, got %+v", eval)
	}
	token, err := eng.IssueHumanApproval(req)
	if err != nil {
		t.Fatal(err)
	}
	req.Approved = token
	res := eng.Execute(context.Background(), req)
	if res.PolicyDecision != "deny" || !strings.Contains(res.PolicyRuleID, "forbidden") {
		t.Errorf("approval overrode the permanent Starlark rule: %+v", res)
	}
	assertNoMarker(t, target)
}

// 🎯T46: dry runs check a token without spending it; the execution that
// follows spends it once (ported from fix/doit-safety).
func TestEvaluatePreservesApprovalForExecute(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		eng := newTestEngineWithL3(t)
		eng.runCommandFn = testexec.New(t).Prints("approved", testexec.Sh("printf approved")...).Run
		req := Request{Command: "printf approved", Cwd: t.TempDir()}
		req.Approved = approveForTest(t, eng, req)
		for range 2 {
			if eval := eng.Evaluate(context.Background(), req); eval.Decision != "allow" {
				t.Fatalf("streaming=%v: dry run: %+v", streaming, eval)
			}
		}
		var res *Result
		if streaming {
			res = eng.ExecuteStreaming(context.Background(), req, nil, nil)
		} else {
			res = eng.Execute(context.Background(), req)
		}
		if res.ExitCode != 0 || res.PolicyDecision != "allow" {
			t.Fatalf("streaming=%v: approved execution: %+v", streaming, res)
		}
		if replay := eng.Execute(context.Background(), req); replay.PolicyDecision != "deny" {
			t.Fatalf("streaming=%v: token replay: %+v", streaming, replay)
		}
	}
}

// A dry run with a mismatched scope or an expired token must neither allow
// nor spend the token.
func TestEvaluateMismatchDoesNotSpendApproval(t *testing.T) {
	eng := newTestEngine(t)
	eng.runCommandFn = testexec.New(t).Expect(testexec.Sh("printf approved")...).Run
	req := Request{Command: "printf approved", Cwd: t.TempDir()}
	token := approveForTest(t, eng, req)
	other := Request{Command: "printf other", Cwd: req.Cwd, Approved: token}
	if eval := eng.Evaluate(context.Background(), other); eval.Decision == "allow" {
		t.Fatalf("dry run approved a different command: %+v", eval)
	}
	req.Approved = token
	if res := eng.Execute(context.Background(), req); res.PolicyDecision != "allow" {
		t.Fatalf("mismatched dry run spent the approval: %+v", res)
	}
}

// 🎯T47: doit_approve's check (ValidateApproval) must leave the token for
// the execution it approves.
func TestValidateApprovalThenExecute(t *testing.T) {
	eng := newTestEngineWithL3(t)
	eng.runCommandFn = testexec.New(t).Prints("approved", testexec.Sh("printf approved")...).Run
	req := Request{Command: "printf approved", Cwd: t.TempDir()}
	token := approveForTest(t, eng, req)
	for range 2 {
		if err := eng.ValidateApproval(token, req.args()); err != nil {
			t.Fatalf("approval check: %v", err)
		}
	}
	if err := eng.ValidateApproval(token, []string{"printf", "other"}); err == nil {
		t.Fatal("approval check accepted a different command")
	}
	req.Approved = token
	if res := eng.Execute(context.Background(), req); res.PolicyDecision != "allow" || res.Stdout != "approved" {
		t.Fatalf("execution after approval check: %+v", res)
	}
}

// Defect hunt 2026-11-20 finding 1: a human approval token never allows a
// spelling the shell turns into a permanently blocked removal. Before the
// fix these evaluated to allow / approval-token. Evaluate only: none of
// these commands is ever executed by the test.
func TestApprovalDoesNotOverridePermanentDenyInAnySpelling(t *testing.T) {
	eng := newTestEngine(t)
	dir := t.TempDir()
	ctx := context.Background()
	for _, cmd := range []string{
		`rm -rf '/'`, `rm -rf /"usr"`, `rm -rf /[u]sr`, `rm -rf "$HOME"`,
		`command rm -rf /`, `env rm -rf /`, `sudo rm -rf /`, `echo ok && rm -rf /`,
	} {
		req := Request{Command: cmd, Cwd: dir}
		token, err := eng.IssueHumanApproval(req)
		if err != nil {
			t.Fatal(err)
		}
		req.Approved = token
		ev := eng.Evaluate(ctx, req)
		if ev.Decision != "deny" || ev.Bypassable {
			t.Errorf("%q: %s by %s (%s)", cmd, ev.Decision, ev.RuleID, ev.Reason)
		}
	}
}
