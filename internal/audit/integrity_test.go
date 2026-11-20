// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 🎯T57: a logger keeps an anchor (file identity, offset and hash of the
// last entry it saw). These tests change the log under a running logger
// and require the next append to refuse, instead of re-reading the tail
// and publishing a chain that verifies with entries missing.

func logN(t *testing.T, l *Logger, names ...string) {
	t.Helper()
	for _, name := range names {
		if _, err := l.Log(name, nil, nil, 0, "", time.Millisecond, "", false, nil); err != nil {
			t.Fatalf("log %s: %v", name, err)
		}
	}
}

func readLines(t *testing.T, path string) [][]byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.SplitAfter(data, []byte("\n"))
}

// forgeChain writes a valid chain of the given pipelines to a new file and
// returns its bytes.
func forgeChain(t *testing.T, names ...string) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "forged.jsonl")
	forger, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, forger, names...)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func mustRefuse(t *testing.T, l *Logger, want string) {
	t.Helper()
	before := l.seq
	_, err := l.Log("after-tamper", nil, nil, 0, "", time.Millisecond, "", false, nil)
	if err == nil {
		t.Fatal("append to a tampered log was accepted")
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("refusal %q does not say %q", err, want)
	}
	if l.seq != before {
		t.Fatalf("refused append moved the chain from seq %d to %d", before, l.seq)
	}
}

func TestTruncatedLogIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, l, "one", "two")
	original, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	first := readLines(t, path)[0]
	if err := os.WriteFile(path, first, 0o600); err != nil { // same inode, shorter
		t.Fatal(err)
	}
	mustRefuse(t, l, "shorter")

	// Putting the bytes back is the recovery; no restart is needed.
	if err := os.WriteFile(path, original, 0o600); err != nil {
		t.Fatal(err)
	}
	if seq, err := l.Log("three", nil, nil, 0, "", time.Millisecond, "", false, nil); err != nil || seq != 3 {
		t.Fatalf("restored log: seq=%d err=%v, want 3", seq, err)
	}
	if err := Verify(path); err != nil {
		t.Fatal(err)
	}
}

func TestDeletedLogIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, l, "one")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, l, "missing")
	if _, err := os.Stat(path); err == nil {
		t.Fatal("refused append recreated the log")
	}
}

// A different file at the path that does not start with a rotation
// record is a replacement, even when it is a valid chain.
func TestReplacedLogIsRefused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, l, "one", "two")
	saved := path + ".saved"
	if err := os.Rename(path, saved); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, forgeChain(t, "forged-1", "forged-2", "forged-3"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, l, "replaced")

	if err := os.Rename(saved, path); err != nil {
		t.Fatal(err)
	}
	if seq, err := l.Log("three", nil, nil, 0, "", time.Millisecond, "", false, nil); err != nil || seq != 3 {
		t.Fatalf("restored log: seq=%d err=%v, want 3", seq, err)
	}
}

// A longer, valid chain written over the same inode no longer holds the
// entry this logger last wrote.
func TestRewrittenLongerLogIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, l, "one", "two")
	forged := forgeChain(t, "a", "b", "c", "d", "e")
	if info, _ := os.Stat(path); int64(len(forged)) <= info.Size() {
		t.Fatalf("fixture: forged chain is not longer (%d bytes)", len(forged))
	}
	if err := os.WriteFile(path, forged, 0o600); err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, l, "rewritten")
}

// The last entry edited in place, same length, hash recomputed: size and
// inode are unchanged, so only the anchor's hash shows the edit.
func TestLastEntryRewrittenInPlaceIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, l, "one", "rm -rf build")
	lines := readLines(t, path)
	var last Entry
	if err := json.Unmarshal(lines[1], &last); err != nil {
		t.Fatal(err)
	}
	last.Pipeline = "ls -la build" // same length as "rm -rf build"
	last.Hash = computeHash(last)
	edited, err := json.Marshal(last)
	if err != nil {
		t.Fatal(err)
	}
	edited = append(edited, '\n')
	if len(edited) != len(lines[1]) {
		t.Fatalf("fixture: edit changed the length (%d != %d)", len(edited), len(lines[1]))
	}
	if err := os.WriteFile(path, append(lines[0], edited...), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, l, "rewritten")
}

// Entries another server appended after this logger's anchor are checked
// before this logger extends them: an edit in the middle of that region
// is not hidden by a valid tail.
func TestForeignEntriesAfterAnchorMustChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, a, "a-1")
	logN(t, b, "b-2", "b-3")
	lines := readLines(t, path)
	var middle Entry
	if err := json.Unmarshal(lines[1], &middle); err != nil {
		t.Fatal(err)
	}
	middle.Pipeline = "c-2" // same length
	middle.Hash = computeHash(middle)
	edited, err := json.Marshal(middle)
	if err != nil {
		t.Fatal(err)
	}
	edited = append(edited, '\n')
	if len(edited) != len(lines[1]) {
		t.Fatalf("fixture: edit changed the length")
	}
	if err := os.WriteFile(path, bytes.Join([][]byte{lines[0], edited, lines[2]}, nil), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, a, "chain")
}

// A torn final line is what a writer leaves when it stops part-way
// through an append. It is not tampering: the next writer removes it,
// records what it removed in a chained entry, and carries on.
func TestTornTailIsRepairedAndRecorded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	first, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, first, "first")
	const torn = `{"seq":2,"ts":"2026-11-20T00:00:00Z","prev_hash":"ab`
	appendRaw(t, path, torn)

	// A server starting on the torn log.
	fresh, err := NewLogger(path, 0)
	if err != nil {
		t.Fatalf("a torn tail stopped the logger: %v", err)
	}
	seq, err := fresh.Log("second", nil, nil, 0, "", time.Millisecond, "", false, nil)
	if err != nil || seq != 3 {
		t.Fatalf("append after a torn tail: seq=%d err=%v, want 3 (2 is the repair record)", seq, err)
	}
	if err := Verify(path); err != nil {
		t.Fatal(err)
	}
	entries, err := Tail(path, 10)
	if err != nil {
		t.Fatal(err)
	}
	repair := entries[1]
	if repair.Pipeline != "<audit-torn-tail>" || !strings.Contains(repair.Error, "incomplete") {
		t.Fatalf("no record of the removed bytes: %+v", repair)
	}
	if raw, _ := json.Marshal(repair); !bytes.Contains(raw, []byte(base64Of(torn))) {
		t.Fatalf("repair record does not keep the removed bytes: %s", raw)
	}
}

// The running logger finds another writer's torn tail the same way.
func TestRunningLoggerRepairsTornTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, l, "first")
	appendRaw(t, path, `{"seq":2,`)
	if seq, err := l.Log("second", nil, nil, 0, "", time.Millisecond, "", false, nil); err != nil || seq != 3 {
		t.Fatalf("append after another writer's torn tail: seq=%d err=%v", seq, err)
	}
	if err := Verify(path); err != nil {
		t.Fatal(err)
	}
}

// A complete line that is not a valid entry is damage or tampering, not a
// crash, and is refused.
func TestInvalidCompleteLineIsNotRepaired(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, l, "first")
	appendRaw(t, path, "{\"seq\":2}\n")
	mustRefuse(t, l, "chain")
	fresh, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fresh.Log("x", nil, nil, 0, "", time.Millisecond, "", false, nil); err == nil {
		t.Fatal("a fresh logger extended an invalid last entry")
	}
}

func appendRaw(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func base64Of(s string) string {
	data, _ := json.Marshal([]byte(s))
	return strings.Trim(string(data), `"`)
}
