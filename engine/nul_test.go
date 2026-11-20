// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"testing"
)

// A NUL truncates a C string. The bytes after it are not a reliable
// picture of what would run, and an approval must not accept the command.
func TestNULCommandIsUnreadableAndNotApproved(t *testing.T) {
	eng := huntEngine(t)
	cwd := t.TempDir()
	req := Request{Command: "echo ok\x00", Cwd: cwd}
	ev := eng.Evaluate(context.Background(), req)
	if ev.Decision != "deny" || ev.Bypassable || ev.RuleID != "deny-unreadable" {
		t.Fatalf("verdict %s %s bypass %v", ev.Decision, ev.RuleID, ev.Bypassable)
	}
	tok, err := eng.IssueHumanApproval(req)
	if err != nil {
		t.Fatal(err)
	}
	req.Approved = tok
	ev = eng.Evaluate(context.Background(), req)
	if ev.Decision != "deny" || ev.Bypassable {
		t.Fatalf("with a token: %s %s bypass %v", ev.Decision, ev.RuleID, ev.Bypassable)
	}
}
