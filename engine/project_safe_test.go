// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// newGoProject writes a Go module with a Makefile whose default recipe
// does nothing, so make and go are project safe commands.
func newGoProject(t *testing.T) string {
	t.Helper()
	proj := t.TempDir()
	for name, body := range map[string]string{
		"go.mod":   "module example.com/p\n\ngo 1.22\n",
		"Makefile": "all:\n\t@true\n",
	} {
		if err := os.WriteFile(filepath.Join(proj, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return proj
}

// Defect hunt 2026-11-20 finding 4: a project safe command allows that
// command, never a longer command line that starts with it. Before the
// fix, `make && echo pwned` was allow / allow-project-safe-commands-go
// for a library caller that passes ProjectRoot.
func TestProjectSafeCommandCoversOnlyThatCommand(t *testing.T) {
	proj := newGoProject(t)
	eng := newTestEngineInRoot(t, proj)
	ctx := context.Background()
	for _, cmd := range []string{"make", "make all", "go test ./...", "'go' list", "make && go vet ./..."} {
		if ev := eng.Evaluate(ctx, Request{Command: cmd, Cwd: proj}); ev.Decision != "allow" {
			t.Errorf("%q: %s (%s)", cmd, ev.Decision, ev.Reason)
		}
	}
	for _, cmd := range []string{
		"make && echo pwned", "make; echo pwned", "make | sh", "go list && echo pwned",
		"make $(echo pwned)", "make > /tmp/x", "CC=evil make", "make\necho pwned",
		"python -m pytest", "go", "(make)", "make `id`",
	} {
		if ev := eng.Evaluate(ctx, Request{Command: cmd, Cwd: proj}); ev.Decision == "allow" {
			t.Errorf("%q: allowed by %s", cmd, ev.RuleID)
		}
	}
	marker := filepath.Join(t.TempDir(), "pwned")
	res := eng.Execute(ctx, Request{Command: "make && touch " + marker, Cwd: proj})
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("second command ran (decision %s, rule %s)", res.PolicyDecision, res.PolicyRuleID)
	}
}
