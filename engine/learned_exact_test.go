// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// newLearningEngine is a test engine with an empty learned-policy store
// in a temporary directory.
func newLearningEngine(t *testing.T) *Engine {
	t.Helper()
	eng := newTestEngine(t)
	eng.storePath = filepath.Join(t.TempDir(), "learned.yaml")
	return eng
}

// Defect hunt 2026-11-20 finding 2 (🎯T56): a human "allow always" for
// one command covers exactly that command. Before the fix, the learned
// entry matched the first two words of any command, so every longer
// command below was allowed at level 2.
func TestLearnedAllowCoversOnlyTheApprovedCommand(t *testing.T) {
	eng := newLearningEngine(t)
	if err := eng.RecordDecision("echo hello", "allow"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if ev := eng.Evaluate(ctx, Request{Command: "echo hello"}); ev.Decision != "allow" {
		t.Fatalf("the approved command itself: %s (%s)", ev.Decision, ev.Reason)
	}
	for _, cmd := range []string{
		"echo hello && echo pwned",
		"echo hello || echo pwned",
		"echo hello | cat",
		"echo hello $(echo pwned)",
		"echo hello `echo pwned`",
		"echo hello\necho pwned",
		"echo hello; echo pwned",
		"echo hello & echo pwned",
		"echo hello > out",
		"echo hello world",
		"echo hello $HOME",
		"(echo hello)",
		"echo hello <<EOF\nx\nEOF",
	} {
		if ev := eng.Evaluate(ctx, Request{Command: cmd}); ev.Decision == "allow" {
			t.Errorf("%q: allowed by %s (%s)", cmd, ev.RuleID, ev.Reason)
		}
	}
}

// The compound form must not run, not only not evaluate to allow.
func TestLearnedAllowDoesNotRunASecondCommand(t *testing.T) {
	eng := newLearningEngine(t)
	dir := t.TempDir()
	if err := eng.RecordDecision("echo hello", "allow"); err != nil {
		t.Fatal(err)
	}
	res := eng.Execute(context.Background(), Request{Command: "echo hello && touch pwned", Cwd: dir})
	if _, err := os.Stat(filepath.Join(dir, "pwned")); err == nil {
		t.Fatalf("second command ran (decision %s, rule %s)", res.PolicyDecision, res.PolicyRuleID)
	}
	if res.PolicyDecision == "allow" {
		t.Fatalf("decision allow by %s", res.PolicyRuleID)
	}
}

// Hunt finding U3 (integrator's confirmation): a learned allow for a
// script invocation let the same script run without content approval
// when anything was appended to the command line.
func TestLearnedAllowNeverRunsAnUnapprovedScript(t *testing.T) {
	eng, _ := newTestEngineForScriptGate(t)
	eng.storePath = filepath.Join(t.TempDir(), "learned.yaml")
	dir := t.TempDir()
	writeShellScript(t, dir, "ok.sh", "touch ran-unapproved\n")
	if err := eng.RecordDecision("bash ok.sh", "allow"); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"bash ok.sh && true", "bash ok.sh | cat", "bash ok.sh; true"} {
		res := eng.Execute(context.Background(), Request{Command: cmd, Cwd: dir})
		if _, err := os.Stat(filepath.Join(dir, "ran-unapproved")); err == nil {
			t.Fatalf("%q ran the unapproved script (decision %s, rule %s)", cmd, res.PolicyDecision, res.PolicyRuleID)
		}
	}
}

// Quoting the approved words differently is the same argv, and the same
// command; it stays allowed. A different argv is not.
func TestLearnedAllowMatchesTheSameWords(t *testing.T) {
	eng := newLearningEngine(t)
	if err := eng.RecordDecision("git status", "allow"); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, cmd := range []string{"git status", "'git' status", `git "status"`, "  git   status  "} {
		if ev := eng.Evaluate(ctx, Request{Command: cmd}); ev.Decision != "allow" {
			t.Errorf("%q: %s (%s)", cmd, ev.Decision, ev.Reason)
		}
	}
	for _, cmd := range []string{"git status --porcelain", "git", "git statu", "GIT=1 git status"} {
		if ev := eng.Evaluate(ctx, Request{Command: cmd}); ev.Decision == "allow" {
			t.Errorf("%q: allowed by %s", cmd, ev.RuleID)
		}
	}
}

// A command too long to remember exactly is not remembered as a prefix:
// RecordDecision refuses an allow it cannot store exactly, and records
// nothing.
func TestRecordDecisionRefusesAnAllowItCannotStoreExactly(t *testing.T) {
	eng := newLearningEngine(t)
	for _, cmd := range []string{"git commit -m x", "echo a && echo b", "echo $HOME", "ls > out"} {
		if err := eng.RecordDecision(cmd, "allow"); err == nil {
			t.Errorf("%q: recorded", cmd)
		}
	}
	if ev := eng.Evaluate(context.Background(), Request{Command: "git commit -m x"}); ev.Decision == "allow" {
		t.Fatalf("allowed by %s", ev.RuleID)
	}
	// A deny still records, and still covers longer commands.
	if err := eng.RecordDecision("git push", "deny"); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"git push", "git push --force origin", "echo hi && git push", "'git' push"} {
		if ev := eng.Evaluate(context.Background(), Request{Command: cmd}); ev.Decision != "deny" {
			t.Errorf("%q: %s, want deny", cmd, ev.Decision)
		}
	}
}
