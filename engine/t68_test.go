// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"testing"
)

// 🎯T68: a wrapper in front of git changes nothing for the config rules.
// Evaluate only; nothing runs.
func TestT68WrappedGitIsJudgedByTheConfigRules(t *testing.T) {
	eng := huntEngine(t)
	for _, cmd := range []string{
		"sudo git -C . push --force",
		"sudo -u root git push -f",
		"nice git reset --hard",
		"command git checkout -- .",
		"GIT push --force",
	} {
		ev := eng.Evaluate(context.Background(), Request{Command: cmd, ExpectedDurationSeconds: 1})
		if ev.Decision != "deny" {
			t.Errorf("%q: %s %s", cmd, ev.Decision, ev.RuleID)
		}
	}
}
