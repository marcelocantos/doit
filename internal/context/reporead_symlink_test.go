// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package context_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	doitctx "github.com/marcelocantos/doit/internal/context"
)

// Ported from fix/doit-safety (🎯T45).

func TestReadRepoFile_SymlinkEscape(t *testing.T) {
	for _, nested := range []bool{false, true} {
		dir := t.TempDir()
		root := filepath.Join(dir, "project")
		sibling := filepath.Join(dir, "project-private")
		for _, path := range []string{root, sibling} {
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
		}
		writeFile(t, sibling, "go.mod", "private sibling data")
		filename := "go.mod"
		if nested {
			writeFile(t, sibling, "config.yaml", "private configuration")
			if err := os.Symlink(sibling, filepath.Join(root, ".doit")); err != nil {
				t.Fatal(err)
			}
			filename = ".doit/config.yaml"
		} else if err := os.Symlink(filepath.Join(sibling, "go.mod"), filepath.Join(root, filename)); err != nil {
			t.Fatal(err)
		}
		if data, err := doitctx.ReadRepoFile(root, filename); err == nil {
			t.Fatalf("symlink escaped root: %q", data)
		}
	}
}

func TestReadRepoFile_SymlinkToDisallowedFile(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "secret.txt", "private data")
	if err := os.Symlink("secret.txt", filepath.Join(root, "go.mod")); err != nil {
		t.Fatal(err)
	}
	if data, err := doitctx.ReadRepoFile(root, "go.mod"); err == nil {
		t.Fatalf("symlink bypassed allowlist: %q", data)
	}
}

func TestReadRepoFile_SymlinkedRoot(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "project")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, root, "package.json", "safe manifest")
	if err := os.Symlink("package.json", filepath.Join(root, "go.mod")); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(parent, "alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	data, err := doitctx.ReadRepoFile(alias, "go.mod")
	if err != nil || string(data) != "safe manifest" {
		t.Fatalf("valid rooted alias: %q %v", data, err)
	}
}

// A symlink between two allowlisted files is fine: CLAUDE.md is commonly
// a symlink to AGENTS.md.
func TestReadRepoFile_ClaudeMDSymlinkToAgentsMD(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "AGENTS.md", "shared instructions")
	if err := os.Symlink("AGENTS.md", filepath.Join(root, "CLAUDE.md")); err != nil {
		t.Fatal(err)
	}
	data, err := doitctx.ReadRepoFile(root, "CLAUDE.md")
	if err != nil || string(data) != "shared instructions" {
		t.Fatalf("CLAUDE.md -> AGENTS.md: %q %v", data, err)
	}
	if ctx := doitctx.Discover(root); ctx.CLAUDEMDContent != "shared instructions" {
		t.Fatalf("Discover did not read CLAUDE.md through the symlink: %q", ctx.CLAUDEMDContent)
	}
}

// From origin/master (PR #48, Fable-5 finding F6, 🎯T45), kept when the two
// histories were merged: an allowlisted name linked to a file outside the
// project root must not be read.
func TestReadRepoFile_RejectsSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "repo")
	if err := os.MkdirAll(root, 0755); err != nil {
		t.Fatalf("mkdir root: %v", err)
	}

	// A secret that lives OUTSIDE the project root.
	secret := filepath.Join(base, "secret.txt")
	const secretContent = "TOP-SECRET-PRIVATE-KEY"
	if err := os.WriteFile(secret, []byte(secretContent), 0600); err != nil {
		t.Fatalf("write secret: %v", err)
	}

	// An allowlisted filename inside the root that points at the secret.
	link := filepath.Join(root, "go.mod")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	data, err := doitctx.ReadRepoFile(root, "go.mod")
	if err == nil {
		t.Fatalf("expected a containment error for a symlink escaping the root, got contents %q", string(data))
	}
	if strings.Contains(string(data), secretContent) {
		t.Fatalf("symlink escape leaked secret contents: %q", string(data))
	}
	if !strings.Contains(err.Error(), "escapes project root") {
		t.Errorf("error = %v, want an 'escapes project root' message", err)
	}
}
