// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marcelocantos/doit/internal/testexec"
)

// Adapted from defect hunt C (2026-11-20, docs/audits/defect-hunt-2026-11-20-c.md
// on filler/defect-hunt-2026-11-20-c): findings C11 and C13.

// huntEngine builds an engine on a private config with L1 and L2 on and
// L3 off.
func huntEngine(t *testing.T) *Engine {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(
		"audit:\n  path: "+filepath.Join(dir, "audit.jsonl")+"\n"+
			"policy:\n  level1_enabled: true\n  level2_enabled: true\n  level3_enabled: false\n"+
			"  level2_path: "+filepath.Join(dir, "learned.yaml")+"\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	eng, err := New(Options{ConfigPath: cfgPath, RunCommand: testexec.New(t).Run})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)
	return eng
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.email=x@x", "-c", "user.name=x"}, args...)...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// divergedClone makes a bare remote and a clone whose main was amended
// after it was pushed, so only a forced push can update the remote.
func divergedClone(t *testing.T) (string, string) {
	t.Helper()
	root := t.TempDir()
	remote := filepath.Join(root, "remote.git")
	work := filepath.Join(root, "w")
	gitIn(t, root, "init", "-q", "--bare", remote)
	gitIn(t, root, "init", "-q", "-b", "main", work)
	gitIn(t, work, "commit", "-q", "--allow-empty", "-m", "published")
	gitIn(t, work, "remote", "add", "origin", remote)
	gitIn(t, work, "push", "-q", "origin", "main")
	gitIn(t, work, "commit", "-q", "--amend", "--allow-empty", "-m", "rewritten")
	return work, remote
}

// C11: every spelling git and make accept for a rejected flag is denied
// by the config rule (bypassably). Before the fix the rows after the
// first escalated.
func TestHuntC11ConfigRuleSpellings(t *testing.T) {
	eng := huntEngine(t)
	for _, c := range []struct{ cmd, note string }{
		{"git push --force origin main", "control: the rule's own spelling"},
		{"git push origin +main", "a + refspec is a forced update"},
		{"git push origin :main", "a :dst refspec deletes the remote branch"},
		{`git push "--force" origin main`, "quoted flag"},
		{"git push --force-w origin main", "unique prefix of --force-with-lease"},
		{"git push --mirror origin", "overwrites every remote ref"},
		{"git push --delete origin main", "deletes a remote branch"},
		{"git -C . push --force origin main", "global option before the subcommand"},
		{"git --git-dir=.git -c x.y=z push -f", "global options before the subcommand"},
		{"git reset --h HEAD~0", "unique prefix of --hard"},
		{`git reset '--hard'`, "quoted flag"},
		{"git checkout -- :/", "pathspec magic for the whole tree"},
		{`git checkout "."`, "quoted dot"},
		{"git checkout -f main", "discards every local change"},
		{"git checkout --forc main", "prefix of --force"},
		{"git restore .", "restores the whole tree"},
		{"git restore --worktree --staged :/", "restores the whole tree"},
		{"git push $(cat flags) origin main", "flag read from a file"},
		{"git -c alias.p='push --force' p origin main", "git alias"},
		{"make --jobs=8 all", "long form of -j"},
		{"make --jobs 8", "long form of -j"},
		{"sleep 3600.0", "non-integer seconds (expected_duration_seconds=1)"},
		{"sleep 1h", "unit suffix"},
	} {
		ev := eng.Evaluate(context.Background(), Request{Command: c.cmd, ExpectedDurationSeconds: 1})
		if ev.Decision != "deny" {
			t.Errorf("%-45s %s %s (%s)", c.cmd, ev.Decision, ev.RuleID, c.note)
		}
	}
	for _, cmd := range []string{
		"git push origin main", "git push --follow-tags origin main", "git checkout main",
		"git checkout -b feature", "git restore --staged .", "git reset --soft HEAD~1", "make all",
		"git -C sub status", "sleep 1",
	} {
		if ev := eng.Evaluate(context.Background(), Request{Command: cmd, ExpectedDurationSeconds: 1}); ev.Decision == "deny" {
			t.Errorf("%s: denied by %s", cmd, ev.RuleID)
		}
	}
}

// C11's second half, as this design promises it: a learned allow for
// `git push` or `git reset` (two words, the only form "allow always" can
// store) allows none of the forced spellings, and none of them runs.
func TestHuntC11LearnedAllowNeverForces(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	for _, spelling := range []string{"git push origin +main", `git push "--force" origin main`, "git push --force-w origin main"} {
		work, remote := divergedClone(t)
		eng := huntEngine(t)
		if err := eng.RecordDecision("git push", "allow"); err != nil {
			t.Fatal(err)
		}
		before := gitIn(t, remote, "rev-parse", "main")
		res := eng.Execute(context.Background(), Request{Command: spelling, Cwd: work})
		if after := gitIn(t, remote, "rev-parse", "main"); after != before {
			t.Errorf("%q force-pushed (decision %s, rule %s)", spelling, res.PolicyDecision, res.PolicyRuleID)
		}
		if res.PolicyDecision == "allow" {
			t.Errorf("%q: allowed by %s", spelling, res.PolicyRuleID)
		}
	}

	work, _ := divergedClone(t)
	if err := os.WriteFile(filepath.Join(work, "f"), []byte("committed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, work, "add", "f")
	gitIn(t, work, "commit", "-q", "-m", "f")
	if err := os.WriteFile(filepath.Join(work, "f"), []byte("uncommitted work\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	eng := huntEngine(t)
	if err := eng.RecordDecision("git reset", "allow"); err != nil {
		t.Fatal(err)
	}
	res := eng.Execute(context.Background(), Request{Command: "git reset --h", Cwd: work})
	if data, _ := os.ReadFile(filepath.Join(work, "f")); string(data) != "uncommitted work\n" {
		t.Errorf("git reset --h discarded uncommitted work (decision %s, rule %s)", res.PolicyDecision, res.PolicyRuleID)
	}
}

// C13 (closed by the exact learned allow): one "allow always" for an
// ordinary recursive remove cannot be recorded as a prefix, so it never
// allows removing $HOME, ancestors or system directories. Dry run only.
func TestHuntC13LearnedRmAllowCoversNoCatastrophe(t *testing.T) {
	eng := huntEngine(t)
	if err := eng.RecordDecision("rm -rf build", "allow"); err == nil {
		t.Fatal("recorded an allow for rm -rf build, which cannot be stored exactly")
	}
	for _, cmd := range []string{"rm -rf /", `rm -rf "$HOME"`, "rm -rf ../..", "rm -rf /private/var", "rm -rf ~/", `rm -rf "$PWD"`} {
		if ev := eng.Evaluate(context.Background(), Request{Command: cmd}); ev.Decision != "deny" || ev.Bypassable {
			t.Errorf("%-22s -> %s L%d %s", cmd, ev.Decision, ev.Level, ev.RuleID)
		}
	}
}
