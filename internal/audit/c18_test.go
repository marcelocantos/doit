// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"os"
	"path/filepath"
	"testing"
)

// Defect hunt C 2026-11-20, C18: rotations made by one logger never lock
// another logger sharing the file out of the log. Before the fix a logger
// followed at most 64 rotations back to the file it last wrote, and then
// refused every append until restarted.
func TestManyRotationsByAnotherLoggerAreFollowed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a, b := newLoggerPair(t, path)
	if _, err := a.Log("echo a", nil, nil, 0, "", 0, "", false, nil); err != nil {
		t.Fatal(err)
	}
	const rotations = 300
	for i := 0; i < rotations; i++ {
		if _, err := b.Log("echo b", nil, nil, 1, "denied", 0, "", false, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := b.Rotate(); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Check(); err != nil {
		t.Fatalf("after %d rotations by another logger: %v", rotations, err)
	}
	if _, err := a.Log("echo a again", nil, nil, 0, "", 0, "", false, nil); err != nil {
		t.Fatalf("append after %d rotations: %v", rotations, err)
	}
}

// A rotation chain that loops back on itself is refused, not followed
// forever: the archive that held a logger's anchor is replaced by a copy
// of a newer file, whose rotation record names an archive already seen.
func TestARotationChainThatLoopsIsRefused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	a, b := newLoggerPair(t, path)
	if _, err := a.Log("echo a", nil, nil, 0, "", 0, "", false, nil); err != nil {
		t.Fatal(err)
	}
	var archives []string
	for i := 0; i < 2; i++ {
		if _, err := b.Log("echo b", nil, nil, 0, "", 0, "", false, nil); err != nil {
			t.Fatal(err)
		}
		name, err := b.Rotate()
		if err != nil {
			t.Fatal(err)
		}
		archives = append(archives, name)
	}
	// archives[0] held a's anchor; archives[1] begins with a record naming
	// archives[0]. Replace archives[0] with a copy of archives[1].
	data, err := os.ReadFile(filepath.Join(dir, filepath.Base(archives[1])))
	if err != nil {
		t.Fatal(err)
	}
	first := filepath.Join(dir, filepath.Base(archives[0]))
	if err := os.Remove(first); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(first, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Check(); err == nil {
		t.Fatal("a looping rotation chain was accepted")
	} else {
		t.Logf("refused: %v", err)
	}
}

func newLoggerPair(t *testing.T, path string) (*Logger, *Logger) {
	t.Helper()
	a, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	return a, b
}
