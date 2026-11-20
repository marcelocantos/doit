// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import "testing"

// approveForTest stands in for the host's human approval step.
func approveForTest(t *testing.T, eng *Engine, req Request) string {
	t.Helper()
	token, err := eng.IssueHumanApproval(req)
	if err != nil {
		t.Fatal(err)
	}
	return token
}
