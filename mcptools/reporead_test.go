// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package mcptools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marcelocantos/doit/engine"
)

// 🎯T45: the agent cannot choose the root that doit_repo_read reads from.
// The first two tests are ported from fix/doit-safety.

func TestRepoReadRejectsAgentRoot(t *testing.T) {
	eng := newTestEngine(t)
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("private sibling data"), 0600); err != nil {
		t.Fatal(err)
	}
	result, err := handleRepoRead(eng)(context.Background(), newCallReq("doit_repo_read", map[string]any{"filename": "go.mod", "project_root": root}))
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError {
		t.Fatalf("agent redirected root: %s", textContent(t, result))
	}
}

func TestRepoReadUsesConfiguredRoot(t *testing.T) {
	root := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfg := "policy:\n  level3_enabled: false\n  level2_enabled: false\naudit:\n  path: " + filepath.Join(t.TempDir(), "audit.jsonl") + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("configured manifest"), 0600); err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(engine.Options{ConfigPath: cfgPath, ProjectRoot: root})
	if err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	for _, requested := range []string{"", root, alias, t.TempDir()} {
		result, err := handleRepoRead(eng)(context.Background(), newCallReq("doit_repo_read", map[string]any{"filename": "go.mod", "project_root": requested}))
		if err != nil {
			t.Fatal(err)
		}
		if requested != "" && requested != root && requested != alias {
			if !result.IsError {
				t.Fatal("accepted a different root")
			}
		} else if result.IsError || textContent(t, result) != "configured manifest" {
			t.Fatalf("trusted root read failed: %+v", result)
		}
	}
}

func TestRepoRead_RejectsForeignProjectRoot(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.test/fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(
		"audit:\n  path: "+filepath.Join(dir, "audit.jsonl")+"\n"+
			"policy:\n  level1_enabled: true\n  level2_enabled: false\n  level3_enabled: false\n"+
			"  level2_path: "+filepath.Join(dir, "learned-policy.yaml")+"\n",
	), 0600); err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(engine.Options{ConfigPath: cfgPath, ProjectRoot: root})
	if err != nil {
		t.Fatal(err)
	}
	result, err := handleRepoRead(eng)(context.Background(), newCallReq("doit_repo_read", map[string]any{
		"filename": "go.mod", "project_root": "/",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError || !strings.Contains(textContent(t, result), "does not match") {
		t.Fatalf("expected project_root=/ to be rejected, got %s", textContent(t, result))
	}
}
