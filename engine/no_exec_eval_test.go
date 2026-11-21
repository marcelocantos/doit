// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// plantedRepo makes dir/repo with plain file writes only, as an agent's
// Write tool can (no git, no chmod): a .git directory whose config names a
// program in every configuration key we know of that makes git run one.
// Each program only appends its key to marker, a file inside the test's
// temporary directory, and fails.
func plantedRepo(t *testing.T, dir, marker string) string {
	t.Helper()
	repo := filepath.Join(dir, "repo")
	run := func(key string) string {
		return "echo " + key + " >> " + marker + "; false"
	}
	included := filepath.Join(dir, "included.cfg")
	config := "[core]\n\trepositoryformatversion = 0\n" +
		"\tfsmonitor = " + run("core.fsmonitor") + "\n" +
		"\tsshCommand = " + run("core.sshCommand") + "\n" +
		"\tpager = " + run("core.pager") + "\n" +
		"\thooksPath = " + filepath.Join(dir, "hooks") + "\n" +
		"[diff]\n\texternal = " + run("diff.external") + "\n" +
		"[filter \"x\"]\n\tclean = " + run("filter.clean") + "\n\tsmudge = " + run("filter.smudge") + "\n" +
		"[credential]\n\thelper = !" + run("credential.helper") + "\n" +
		"[include]\n\tpath = " + included + "\n" +
		"[includeIf \"gitdir:" + repo + "/\"]\n\tpath = " + included + "\n"
	files := map[string]string{
		".git/HEAD":          "ref: refs/heads/main\n",
		".git/config":        config,
		".git/objects/.keep": "",
		".git/refs/.keep":    "",
		".gitattributes":     "* filter=x\n",
		"a":                  "x",
		"b":                  "y",
	}
	for name, body := range files {
		p := filepath.Join(repo, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(included, []byte("[core]\n\tfsmonitor = "+run("include.fsmonitor")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return repo
}

// Evaluating a command never runs a program the inspected tree chooses
// (defect hunt C 2026-11-20, finding C1). Before the fix, evaluating
// `rm <repo>/a` ran `git ls-files` in <repo> to label the audit tier, and
// git ran the planted core.fsmonitor: on a dry run, on a command a human
// had set to deny always, with no audit record of what ran.
func TestEvaluationNeverRunsAProgramTheTreeChooses(t *testing.T) {
	eng := huntEngine(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker")
	repo := plantedRepo(t, dir, marker)
	a := filepath.Join(repo, "a")
	b := filepath.Join(repo, "b")

	denied := "rm " + a
	if err := eng.RecordDecision(denied, "deny"); err != nil {
		t.Fatal(err)
	}
	for _, req := range []Request{
		{Command: denied, Cwd: dir},
		{Command: "rm a", Cwd: repo},
		{Command: "rm a b", Cwd: repo},
		{Command: "rm -f " + a + " " + b, Cwd: dir},
		{Command: "rm -- " + a, Cwd: dir},
		{Args: []string{"rm", a}, Cwd: dir},
	} {
		ev := eng.Evaluate(context.Background(), req)
		t.Logf("%q in %s: %s L%d %s", req.command(), req.Cwd, ev.Decision, ev.Level, ev.RuleID)
	}
	// Execute of the denied command: refused, and still nothing runs.
	res := eng.Execute(context.Background(), Request{Command: denied, Cwd: dir})
	if res.PolicyDecision != "deny" {
		t.Fatalf("expected the learned deny on Execute, got %q", res.PolicyDecision)
	}
	for _, p := range []string{a, b} {
		if _, err := os.Stat(p); err != nil {
			t.Fatalf("%s was removed: %v", p, err)
		}
	}
	if data, err := os.ReadFile(marker); err == nil {
		t.Fatalf("evaluation ran programs from the inspected tree's git config (%d runs):\n%s",
			strings.Count(string(data), "\n"), data)
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
