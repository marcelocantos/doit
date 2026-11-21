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

// The reviewing model never starts in the tree it reviews. Claude Code
// loads the working directory's CLAUDE.md, its .claude/settings.json
// (whose hooks are programs) and runs git there, which reads the planted
// repository's config. The reviewer runs in "/", which no agent running
// as the user can write to, so no file the agent wrote above or at its
// working directory is read. No model is called: a fake claude on PATH
// records its working directory and answers escalate.
func TestReviewerNeverStartsInTheReviewedTree(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "claude-cwd")
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	fake := "#!/bin/sh\npwd -P >> '" + marker + "'\necho '{\"decision\":\"escalate\",\"reasoning\":\"fake reviewer\"}'\n"
	if err := os.WriteFile(filepath.Join(bin, "claude"), []byte(fake), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":/usr/bin:/bin")

	root := filepath.Join(dir, "project")
	if err := os.MkdirAll(filepath.Join(root, ".claude"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(
		"audit:\n  path: "+filepath.Join(dir, "audit.jsonl")+"\n"+
			"policy:\n  level1_enabled: true\n  level2_enabled: false\n  level3_enabled: true\n  level3_timeout: 10s\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	eng, err := New(Options{ConfigPath: cfgPath, ProjectRoot: root})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)

	ev := eng.Evaluate(context.Background(), Request{Command: "rm notes.txt", Cwd: root})
	t.Logf("verdict: %s L%d %q", ev.Decision, ev.Level, ev.Reason)
	data, err := os.ReadFile(marker)
	if err != nil {
		t.Fatalf("the fake reviewer did not run (%v); verdict %+v", err, ev)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if line != "/" {
			t.Errorf("reviewer started in %q, want /", line)
		}
	}
}
