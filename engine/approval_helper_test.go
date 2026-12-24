// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"strings"
	"testing"
)

// approveForTest stands in for the host's human approval step.
func approveForTest(t *testing.T, eng *Engine, req Request) string {
	t.Helper()
	token, err := eng.IssueHumanApproval(req)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// An engine with no runner does not fall back to the machine under go
// test: a test that forgets its fake fails loudly and runs nothing.
func TestRealExecutorIsUnreachableWithoutARunner(t *testing.T) {
	eng := newTestEngineWithL3(t)
	eng.runCommandFn = nil
	defer func() {
		if r, _ := recover().(string); !strings.Contains(r, "reached the real executor") {
			t.Fatalf("want a panic naming the real executor, got %q", r)
		}
	}()
	eng.Execute(context.Background(), Request{Command: "printf x", Cwd: t.TempDir()})
}
