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
)

// breakAuditLog makes every later append fail: a directory now sits at
// the log path.
func breakAuditLog(t *testing.T, eng *Engine) {
	t.Helper()
	if err := os.RemoveAll(eng.AuditPath()); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(eng.AuditPath(), 0o700); err != nil {
		t.Fatal(err)
	}
}

// 🎯T43, 🎯T54: when a command's record cannot be written, the caller
// learns it from the result (ported from fix/doit-safety). Since T54 the
// log is checked before the command starts, so the command is refused.
func TestExecuteSurfacesAuditWriteFailure(t *testing.T) {
	for _, streaming := range []bool{false, true} {
		eng := newTestEngineWithL3(t)
		breakAuditLog(t, eng)
		var res *Result
		var stderr strings.Builder
		req := Request{Command: "printf approved", Cwd: t.TempDir()}
		if streaming {
			res = eng.ExecuteStreaming(context.Background(), req, nil, &stderr)
		} else {
			res = eng.Execute(context.Background(), req)
			stderr.WriteString(res.Stderr)
		}
		if res.PolicyDecision != "allow" {
			t.Fatalf("fixture: want an allowed command, got %+v", res)
		}
		if res.ExitCode == 0 || res.AuditError == "" || !strings.Contains(stderr.String(), "audit log") {
			t.Errorf("streaming=%v: audit failure hidden: result=%+v stderr=%q", streaming, res, stderr.String())
		}
	}
}

// A refusal whose record cannot be written still refuses, and says the
// record is missing.
func TestDenialReportsAuditWriteFailure(t *testing.T) {
	eng := newTestEngine(t)
	breakAuditLog(t, eng)
	res := eng.Execute(context.Background(), Request{Command: "printf x", Cwd: t.TempDir()})
	if res.ExitCode == 0 || res.PolicyDecision == "allow" || !strings.Contains(res.Stderr, "audit log") {
		t.Fatalf("want a refusal that reports the missing record, got %+v", res)
	}
}

// A script approval that cannot be audited is not granted.
func TestScriptApprovalRequiresAuditRecord(t *testing.T) {
	eng := newTestEngine(t)
	eng.scriptStore = script.NewStore(filepath.Join(t.TempDir(), "approvals.yaml"))
	breakAuditLog(t, eng)
	const hash = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	if _, err := eng.ApproveScript(hash, "/fixture.sh", "fixture"); err == nil {
		t.Fatal("approval succeeded without an audit record")
	}
	approvals, err := eng.ListScriptApprovals()
	if err != nil {
		t.Fatal(err)
	}
	if len(approvals) != 0 {
		t.Fatalf("unaudited approval was stored: %+v", approvals)
	}
}
