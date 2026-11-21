// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package builtin

import (
	"testing"

	"github.com/marcelocantos/doit/internal/cap"
)

// rm is dangerous whatever it removes. Its tier used to depend on whether
// git tracked the operands, which meant running git on the inspected tree
// during evaluation (defect hunt C 2026-11-20, C1; the engine test
// TestEvaluationNeverRunsAProgramTheTreeChooses covers the mechanism).
func TestRmTierIsAlwaysDangerous(t *testing.T) {
	if got := (&Rm{}).Tier(); got != cap.TierDangerous {
		t.Errorf("Rm.Tier() = %v, want dangerous", got)
	}
}
