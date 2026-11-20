// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package context_test

import (
	"os"
	"path/filepath"
	"testing"

	doitctx "github.com/marcelocantos/doit/internal/context"
)

func TestReadRepoFileRejectsSymlinkEscapes(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	secret := []byte("secret-fixture\n")
	if err := os.WriteFile(filepath.Join(outside, "secret"), secret, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "sub"), 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(outside, "hop")
	if err := os.Symlink(filepath.Join(outside, "secret"), link); err != nil {
		t.Fatal(err)
	}

	outsideName := filepath.Base(outside)
	cases := []string{
		filepath.Join(outside, "secret"),
		link,
		"sub/../../" + outsideName + "/secret",
	}
	for _, target := range cases {
		if err := os.Symlink(target, filepath.Join(root, "go.mod")); err != nil {
			t.Fatal(err)
		}
		data, err := doitctx.ReadRepoFile(root, "go.mod")
		os.Remove(filepath.Join(root, "go.mod"))
		if err == nil {
			t.Fatalf("symlink %s returned %q", target, data)
		}
		if string(data) == string(secret) {
			t.Fatalf("symlink %s leaked the outside file", target)
		}
	}
}
