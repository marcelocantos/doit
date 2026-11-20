// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/marcelocantos/doit/internal/shell"
)

// Level2 evaluates commands against the learned policy store.
type Level2 struct {
	entries []PolicyEntry
}

// NewLevel2 creates a Level2 engine from ordered policy entries.
func NewLevel2(entries []PolicyEntry) *Level2 {
	return &Level2{entries: entries}
}

// EntryCount returns the number of loaded policy entries.
func (l *Level2) EntryCount() int {
	return len(l.entries)
}

// Evaluate runs matching against the learned policy store.
//
// When req.Retry is true, Level 2 is bypassed entirely (returns Escalate).
// Learned policies are not hardcoded safety rules.
//
// A learned allow covers exactly the command that was approved, never a
// longer command that contains it: it matches only when the request is
// a single simple command (no operators, redirections, substitutions,
// expansions or assignments) whose words, after quote removal, are
// exactly the entry's cap and subcommand. A learned deny (or escalate)
// covers every command the request may run, including commands after
// &&, in pipelines, inside substitutions, behind wrappers such as sudo,
// and any whose words are not known until the shell runs.
func (l *Level2) Evaluate(req *Request) *Result {
	if req.Retry {
		return &Result{
			Decision: Escalate,
			Level:    2,
			Reason:   "--retry bypasses Level 2",
		}
	}

	if req.Command == "" {
		return &Result{
			Decision: Escalate,
			Level:    2,
			Reason:   "empty command",
		}
	}

	exact := exactArgs(req)
	invs := req.invocations()
	for _, entry := range l.entries {
		if !entry.Approved {
			continue
		}
		dec, err := ParseDecision(entry.Decision)
		if err != nil {
			continue // skip entries with invalid decisions
		}
		var matched bool
		if dec == Allow {
			matched = exact != nil && exactlyMatches(exact, &entry.Match)
		} else {
			for _, inv := range invs {
				if couldMatchCriteria(inv, &entry.Match) {
					matched = true
					break
				}
			}
		}
		if matched {
			return &Result{
				Decision: dec,
				Level:    2,
				Reason:   fmt.Sprintf("matched learned policy %q: %s", entry.ID, entry.Reasoning),
				RuleID:   entry.ID,
			}
		}
	}

	name := ""
	if exact != nil {
		name = exact[0]
	}
	return &Result{
		Decision: Escalate,
		Level:    2,
		Reason:   strings.TrimSpace(fmt.Sprintf("no learned policy for %s", name)),
	}
}

// exactArgs returns the argv of req when it is one plain simple command
// with only literal words, no assignments and no redirections; nil
// otherwise.
func exactArgs(req *Request) []string {
	s, err := req.view()
	if err != nil {
		return nil
	}
	c := s.Single()
	if c == nil || len(c.Words) == 0 || len(c.Assigns) > 0 || len(c.Redirects) > 0 || !c.Literal() {
		return nil
	}
	return c.Args()
}

// ExactCriteria returns the match criteria that cover exactly command,
// or ok false when command cannot be stored exactly: it must be a single
// plain simple command of one or two literal words.
func ExactCriteria(command string) (MatchCriteria, bool) {
	args := exactArgs(&Request{Command: command})
	switch len(args) {
	case 1:
		return MatchCriteria{Cap: args[0]}, true
	case 2:
		return MatchCriteria{Cap: args[0], Subcmd: args[1]}, true
	}
	return MatchCriteria{}, false
}

// PatternCriteria returns criteria naming the first command of command
// by its first word and, if literal, its second, for a learned deny. ok
// is false when the first word is not known before the shell runs.
func PatternCriteria(command string) (MatchCriteria, bool) {
	s, err := shell.Parse(command)
	if err != nil {
		return MatchCriteria{}, false
	}
	for _, c := range s.Commands {
		if len(c.Words) == 0 {
			continue
		}
		if !c.Words[0].Literal {
			return MatchCriteria{}, false
		}
		m := MatchCriteria{Cap: c.Words[0].Value}
		if len(c.Words) > 1 && c.Words[1].Literal {
			m.Subcmd = c.Words[1].Value
		}
		return m, true
	}
	return MatchCriteria{}, false
}

// exactlyMatches reports whether args is exactly the command m names: its
// cap, then its subcommand if it has one. Criteria with flag or argument
// constraints describe a family of commands, not one, and never allow.
func exactlyMatches(args []string, m *MatchCriteria) bool {
	if len(m.HasFlags) > 0 || len(m.NoFlags) > 0 || len(m.ArgsGlob) > 0 || m.Cap == "" {
		return false
	}
	want := []string{m.Cap}
	if m.Subcmd != "" {
		want = append(want, m.Subcmd)
	}
	return slices.Equal(args, want)
}

// couldMatchCriteria reports whether inv could satisfy m once the shell
// has expanded its words. Unknown words are taken as possibly matching.
func couldMatchCriteria(inv invocation, m *MatchCriteria) bool {
	return couldMatchCommand(inv, m.Cap, m.Subcmd, func(args []shell.Word) bool {
		if len(m.HasFlags) > 0 && !couldHaveFlag(args, m.HasFlags) {
			return false
		}
		// NoFlags: a flag that is certainly present rules the entry out.
		if len(m.NoFlags) > 0 && HasAnyFlag(literalValues(args), m.NoFlags...) {
			return false
		}
		if len(m.ArgsGlob) > 0 {
			if anySplit(args) {
				return true
			}
			var known []string
			unknown := false
			for _, w := range args {
				if w.Literal {
					known = append(known, w.Value)
				} else {
					unknown = true
				}
			}
			positional := extractPositionalArgs(known, "")
			if len(positional) == 0 && !unknown {
				return false
			}
			for _, arg := range positional {
				if !matchAnyGlob(arg, m.ArgsGlob) {
					return false
				}
			}
		}
		return true
	})
}

// extractPositionalArgs returns non-flag arguments after the subcmd.
func extractPositionalArgs(args []string, subcmd string) []string {
	start := 0
	if subcmd != "" && len(args) > 0 && args[0] == subcmd {
		start = 1
	}
	var pos []string
	pastDashes := false
	for _, arg := range args[start:] {
		if arg == "--" {
			pastDashes = true
			continue
		}
		if !pastDashes && strings.HasPrefix(arg, "-") {
			continue
		}
		pos = append(pos, arg)
	}
	return pos
}

// matchAnyGlob checks if s matches any of the glob patterns.
func matchAnyGlob(s string, patterns []string) bool {
	for _, p := range patterns {
		if matched, _ := filepath.Match(p, s); matched {
			return true
		}
	}
	return false
}
