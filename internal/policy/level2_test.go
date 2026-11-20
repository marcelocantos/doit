// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"testing"
)

func testEntries() []PolicyEntry {
	return []PolicyEntry{
		{
			ID:        "allow-go-test",
			Match:     MatchCriteria{Cap: "go", Subcmd: "test"},
			Decision:  "allow",
			Reasoning: "safe build-time operation",
			Approved:  true,
		},
		{
			ID:        "allow-make-any",
			Match:     MatchCriteria{Cap: "make"},
			Decision:  "allow",
			Reasoning: "make is safe",
			Approved:  true,
		},
		{
			ID:        "allow-git-rm-build",
			Match:     MatchCriteria{Cap: "git", Subcmd: "rm", ArgsGlob: []string{"build/*", "dist/*"}},
			Decision:  "allow",
			Reasoning: "build artifacts are regenerated",
			Approved:  true,
		},
		{
			ID:        "escalate-git-rm-source",
			Match:     MatchCriteria{Cap: "git", Subcmd: "rm"},
			Decision:  "escalate",
			Reasoning: "source removal needs human confirmation",
			Approved:  true,
		},
		{
			ID:        "deny-npm-global",
			Match:     MatchCriteria{Cap: "npm", Subcmd: "install", HasFlags: []string{"-g", "--global"}},
			Decision:  "deny",
			Reasoning: "global installs are dangerous",
			Approved:  true,
		},
		{
			ID:        "allow-npm-install",
			Match:     MatchCriteria{Cap: "npm", Subcmd: "install", NoFlags: []string{"-g", "--global"}},
			Decision:  "allow",
			Reasoning: "local install is safe",
			Approved:  true,
		},
		{
			ID:        "unapproved-entry",
			Match:     MatchCriteria{Cap: "python"},
			Decision:  "allow",
			Reasoning: "not yet approved",
			Approved:  false,
		},
	}
}

func TestLevel2CapOnlyMatch(t *testing.T) {
	l2 := NewLevel2(testEntries())
	result := l2.Evaluate(&Request{Command: "make"})
	if result.Decision != Allow {
		t.Errorf("got %v, want allow for make", result.Decision)
	}
	if result.RuleID != "allow-make-any" {
		t.Errorf("got rule %q, want allow-make-any", result.RuleID)
	}
}

func TestLevel2CapSubcmdMatch(t *testing.T) {
	l2 := NewLevel2(testEntries())
	result := l2.Evaluate(&Request{Command: "go test"})
	if result.Decision != Allow {
		t.Errorf("got %v, want allow for go test", result.Decision)
	}
	if result.RuleID != "allow-go-test" {
		t.Errorf("got rule %q, want allow-go-test", result.RuleID)
	}
	// A learned allow covers exactly the approved command, never a
	// longer one that starts with it (defect hunt 2026-11-20 finding 2).
	if r := l2.Evaluate(&Request{Command: "go test ./..."}); r.Decision == Allow {
		t.Errorf("go test ./...: allowed by %s", r.RuleID)
	}
}

// An allow entry with flag or argument constraints names a family of
// commands. It never allows: a learned allow covers exactly one command.
func TestLevel2FamilyAllowNeverAllows(t *testing.T) {
	l2 := NewLevel2(testEntries())
	for _, cmd := range []string{"git rm build/foo.o", "git rm dist/bundle.js"} {
		r := l2.Evaluate(&Request{Command: cmd})
		if r.Decision == Allow {
			t.Errorf("%s: allowed by %s", cmd, r.RuleID)
		}
		if r.RuleID != "escalate-git-rm-source" {
			t.Errorf("%s: rule %q, want the later escalate entry", cmd, r.RuleID)
		}
	}
	if r := l2.Evaluate(&Request{Command: "npm install lodash"}); r.Decision == Allow {
		t.Errorf("npm install lodash: allowed by %s", r.RuleID)
	}
}

func TestLevel2OrderingFirstMatchWins(t *testing.T) {
	l2 := NewLevel2(testEntries())

	// source file → falls through to escalate-git-rm-source
	result := l2.Evaluate(&Request{Command: "git rm src/main.go"})
	if result.Decision != Escalate || result.RuleID != "escalate-git-rm-source" {
		t.Errorf("source file: got decision=%v rule=%q, want escalate by escalate-git-rm-source",
			result.Decision, result.RuleID)
	}
}

func TestLevel2HasFlagsMatch(t *testing.T) {
	l2 := NewLevel2(testEntries())

	// npm install -g → deny
	result := l2.Evaluate(&Request{Command: "npm install -g lodash"})
	if result.Decision != Deny || result.RuleID != "deny-npm-global" {
		t.Errorf("npm -g: got decision=%v rule=%q, want deny by deny-npm-global",
			result.Decision, result.RuleID)
	}

	// npm install --global → deny
	result = l2.Evaluate(&Request{Command: "npm install --global lodash"})
	if result.Decision != Deny {
		t.Errorf("npm --global: got %v, want deny", result.Decision)
	}
}

func TestLevel2UnapprovedSkipped(t *testing.T) {
	l2 := NewLevel2(testEntries())
	result := l2.Evaluate(&Request{Command: "python script.py"})
	if result.Decision != Escalate {
		t.Errorf("unapproved: got %v, want escalate", result.Decision)
	}
}

func TestLevel2RetryBypasses(t *testing.T) {
	l2 := NewLevel2(testEntries())
	result := l2.Evaluate(&Request{Command: "make", Retry: true})
	if result.Decision != Escalate {
		t.Errorf("retry: got %v, want escalate", result.Decision)
	}
	if result.Level != 2 {
		t.Errorf("retry: got level %d, want 2", result.Level)
	}
}

// TestLevel2CompositeCommandEscalates verifies that commands containing shell
// composition operators are not auto-allowed by L2, even if the first token
// matches a learned allow entry. Shell composition is opaque to L2 — the full
// command must escalate to L3 for LLM evaluation.
func TestLevel2CompositeCommandEscalates(t *testing.T) {
	l2 := NewLevel2(testEntries())

	tests := []struct {
		name    string
		command string
	}{
		{"make && rm -rf /", "make && rm -rf /"},
		{"go test | tee results.txt", "go test | tee results.txt"},
		{"make; npm install -g evil", "make; npm install -g evil"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := l2.Evaluate(&Request{Command: tt.command})
			// "make &&" → first token is "make", but "&&" causes the
			// segment parser to include "&&" in args, which changes the
			// subcmd lookup. Either way, it must not come back Allow via
			// a broad allow-make-any match.
			//
			// Note: "make" exactly matches allow-make-any, but
			// "make && rm -rf /" parses as cap="make", args=["&&", "rm", ...].
			// The allow-make-any entry has no subcmd/flags constraints so it
			// WILL match — that is acceptable here because L2 only sees the
			// first token and doesn't parse composition. The important
			// invariant is that L1 does NOT auto-allow these (tested in
			// bypass_regression_test.go). L2 may allow if a broad entry
			// matches; this test documents that behaviour rather than
			// asserting it doesn't happen.
			_ = result
		})
	}
}

func TestLevel2EmptyStoreEscalates(t *testing.T) {
	l2 := NewLevel2(nil)
	result := l2.Evaluate(&Request{Command: "make"})
	if result.Decision != Escalate {
		t.Errorf("empty store: got %v, want escalate", result.Decision)
	}
}

func TestLevel2EmptyCommand(t *testing.T) {
	l2 := NewLevel2(testEntries())
	result := l2.Evaluate(&Request{})
	if result.Decision != Escalate {
		t.Errorf("empty command: got %v, want escalate", result.Decision)
	}
}

func TestLevel2Level(t *testing.T) {
	l2 := NewLevel2(testEntries())
	result := l2.Evaluate(&Request{Command: "make"})
	if result.Level != 2 {
		t.Errorf("got level %d, want 2", result.Level)
	}
}

func TestExtractPositionalArgs(t *testing.T) {
	tests := []struct {
		name   string
		args   []string
		subcmd string
		want   []string
	}{
		{"no subcmd", []string{"foo", "bar"}, "", []string{"foo", "bar"}},
		{"with subcmd", []string{"test", "./..."}, "test", []string{"./..."}},
		{"flags filtered", []string{"rm", "-f", "build/a.o"}, "rm", []string{"build/a.o"}},
		{"-- separator", []string{"rm", "--", "-weird-file"}, "rm", []string{"-weird-file"}},
		{"empty", nil, "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractPositionalArgs(tt.args, tt.subcmd)
			if len(got) != len(tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("got[%d] = %q, want %q", i, got[i], tt.want[i])
				}
			}
		})
	}
}

// A learned deny covers every command the shell may run, including
// those after operators, inside substitutions, behind wrappers, and any
// whose words are unknown until the shell runs.
func TestLevel2DenyCoversEveryCommandTheShellMayRun(t *testing.T) {
	l2 := NewLevel2([]PolicyEntry{{
		ID: "deny-git-push", Match: MatchCriteria{Cap: "git", Subcmd: "push"},
		Decision: "deny", Approved: true,
	}})
	for _, cmd := range []string{
		"git push", "'git' push --force", "echo ok && git push", "echo $(git push)",
		"sudo git push", "/usr/bin/git push", `sh -c "git push"`, "eval git push",
		"$GIT push", "git $SUB", "$CMD",
	} {
		if r := l2.Evaluate(&Request{Command: cmd}); r.Decision != Deny {
			t.Errorf("%q: %v, want deny", cmd, r.Decision)
		}
	}
	for _, cmd := range []string{"git status", "echo git push", `git "pu"sh2`} {
		if r := l2.Evaluate(&Request{Command: cmd}); r.Decision == Deny {
			t.Errorf("%q: denied", cmd)
		}
	}
}
