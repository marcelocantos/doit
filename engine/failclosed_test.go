// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/marcelocantos/doit/internal/policy"
)

// runModes executes req through both entry points.
func runModes(eng *Engine, req Request) map[string]*Result {
	ctx := context.Background()
	return map[string]*Result{
		"buffered":  eng.Execute(ctx, req),
		"streaming": eng.ExecuteStreaming(ctx, req, io.Discard, io.Discard),
	}
}

func assertNoMarker(t *testing.T, marker string) {
	t.Helper()
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("command side effect exists: %s (err=%v)", marker, err)
	}
}

// 🎯T40: an Escalate from L1 or L2 with L3 disabled must not run the
// command, with or without --retry, through either entry point.
func TestExecuteFailsClosedWithoutL3(t *testing.T) {
	for _, tc := range []struct {
		name  string
		l2    bool
		retry bool
	}{
		{"L1", false, false},
		{"L1 retry", false, true},
		{"L2", true, false},
		{"L2 retry", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			eng := newTestEngine(t)
			if tc.l2 {
				eng.policyL2 = policy.NewLevel2(nil)
			}
			dir := t.TempDir()
			marker := filepath.Join(dir, "marker")
			for mode, res := range runModes(eng, Request{Command: "touch " + marker, Cwd: dir, Retry: tc.retry}) {
				if res.ExitCode == 0 || res.PolicyDecision == "allow" {
					t.Errorf("%s: non-Allow result executed: %+v", mode, res)
				}
				assertNoMarker(t, marker)
			}
		})
	}
}

// A compound command escalates at L1 (first token is not a known rule),
// so neither half may run.
func TestExecuteCompoundCommandFailsClosed(t *testing.T) {
	eng := newTestEngine(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker")
	victim := filepath.Join(dir, "victim")
	if err := os.Mkdir(victim, 0o700); err != nil {
		t.Fatal(err)
	}
	for mode, res := range runModes(eng, Request{Command: "touch " + marker + " && rm -r -f " + victim, Cwd: dir}) {
		if res.ExitCode == 0 || res.PolicyDecision == "allow" {
			t.Errorf("%s: compound command ran: %+v", mode, res)
		}
	}
	assertNoMarker(t, marker)
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("compound command removed %s: %v", victim, err)
	}
}

// Policy must evaluate the command that will be executed. A request that
// carries both Command and Args must not get one approved and the other
// run.
func TestPolicyAndExecutionSeeSameCommand(t *testing.T) {
	eng := newTestEngine(t)
	eng.policyL2 = policy.NewLevel2([]policy.PolicyEntry{{
		ID: "allow-printf", Match: policy.MatchCriteria{Cap: "printf"}, Decision: "allow", Approved: true,
	}})
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker")
	req := Request{Command: "printf safe", Args: []string{"touch", marker}, Cwd: dir}
	for mode, res := range runModes(eng, req) {
		if res.PolicyDecision == "allow" || res.ExitCode == 0 {
			t.Errorf("%s: Args ran under the decision for Command: %+v", mode, res)
		}
	}
	assertNoMarker(t, marker)
}

// 🎯T48.7: GNU's long recursive flag is the same catastrophic delete.
// Evaluate only; nothing runs.
func TestEvaluateDeniesGNURecursiveRm(t *testing.T) {
	eng := newTestEngine(t)
	for _, command := range []string{
		"rm --recursive --force /",
		"rm --recursive /home",
		"rm --recursive .",
	} {
		res := eng.Evaluate(context.Background(), Request{Command: command})
		if res.Decision != "deny" || res.RuleID != "deny-rm-catastrophic" {
			t.Errorf("%s: got %s %s", command, res.Decision, res.RuleID)
		}
	}
}
