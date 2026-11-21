// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package builtin

import (
	"fmt"

	"github.com/marcelocantos/doit/internal/cap"
)

// Rm implements the rm capability. Its tier is always dangerous.
//
// It used to label a non-recursive rm of git-tracked files as write tier
// by running `git ls-files` in each operand's directory. That ran git on
// the tree being inspected, and git runs programs the repository's own
// configuration names (core.fsmonitor, an included config file, ...), so
// evaluating a command ran a program chosen by that tree (defect hunt C
// 2026-11-20, C1). Evaluation runs no program; the label is the fixed tier.
type Rm struct{ Base }

var _ cap.Capability = (*Rm)(nil)

func (r *Rm) Name() string { return "rm" }
func (r *Rm) Description() string {
	return "remove files or directories"
}

func (r *Rm) Tier() cap.Tier { return cap.TierDangerous }

func (r *Rm) Validate(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("rm requires at least one argument")
	}
	return nil
}
