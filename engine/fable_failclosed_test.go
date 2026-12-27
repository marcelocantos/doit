// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// TestExecute_FailsClosedOnEscalate reproduces Fable-5 finding F1 (🎯T40, the
// CRITICAL fail-open bug): with L3 disabled/nil, a command that no L1/L2 rule
// recognises resolves to Escalate, and Execute must NOT run it. Before the fix
// the Escalate fell through both guards straight to runCommand.
func TestExecute_FailsClosedOnEscalate(t *testing.T) {
	eng := newTestEngine(t) // level3_enabled:false => policyL3 and tokenStore nil
	dir := t.TempDir()
	marker := filepath.Join(dir, "PWNED")

	res := eng.Execute(context.Background(), Request{
		Command: "touch " + marker,
		Cwd:     dir,
	})

	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("fail-open: escalated command executed and created %s", marker)
	}
	if res.ExitCode == 0 {
		t.Errorf("expected non-zero exit for a fail-closed escalate, got %d", res.ExitCode)
	}
	if res.PolicyDecision == "allow" {
		t.Errorf("policy decision = allow; an escalate must not be reported as allow")
	}
}

// TestExecuteStreaming_FailsClosedOnEscalate is the streaming counterpart.
func TestExecuteStreaming_FailsClosedOnEscalate(t *testing.T) {
	eng := newTestEngine(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, "PWNED")

	res := eng.ExecuteStreaming(context.Background(), Request{
		Command: "touch " + marker,
		Cwd:     dir,
	}, io.Discard, io.Discard)

	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("fail-open: escalated command executed and created %s", marker)
	}
	if res.ExitCode == 0 {
		t.Errorf("expected non-zero exit for a fail-closed escalate, got %d", res.ExitCode)
	}
}

// The other four tests of origin/master's PR #48 are not here. When the two
// histories were merged, the tree kept the later implementation of 🎯T40,
// 🎯T41, 🎯T46 and 🎯T47, and each of those tests has a counterpart written
// against it:
//
//   - TestExecute_HumanRetryStillExecutes asserted that Request.Retry alone
//     authorises an escalated command. Here it does not: a human decision
//     is a single-use token bound to the command, folder, environment and
//     timeout (Engine.IssueHumanApproval). TestExecuteFailsClosedWithoutL3
//     holds the refusal with Retry set; mcptools
//     TestElicitation_AllowOnceExecutes holds the approved run.
//   - TestExecute_RejectsSelfIssuedToken replayed a token the engine issued
//     to itself. The engine no longer issues tokens, so there is none to
//     replay: TestEscalationCannotSelfApprove, and policy
//     TestTokenRequiresHumanProvenance.
//   - TestEvaluateDoesNotConsumeToken: TestEvaluatePreservesApprovalForExecute.
//   - TestValidateApprovalDoesNotConsumeToken: TestValidateApprovalThenExecute.
