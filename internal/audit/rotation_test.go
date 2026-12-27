// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 🎯T57: rotation is the one legitimate way for the file at the log path
// to change identity. It archives the file under a new name and starts
// the new one with a chained record naming the archive, so a running
// logger can check that the archive still holds what it last saw.

// readChain returns every entry across the archives named by rotation
// records, oldest first, ending with the file at path.
func readChain(t *testing.T, path string) []Entry {
	t.Helper()
	var files []string
	for name := path; ; {
		files = append([]string{name}, files...)
		lines := readLines(t, name)
		var first Entry
		if err := json.Unmarshal(lines[0], &first); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if first.RotatedFrom == "" {
			break
		}
		name = filepath.Join(filepath.Dir(path), first.RotatedFrom)
	}
	var all []Entry
	for _, name := range files {
		if err := Verify(name); err != nil {
			t.Fatalf("verify %s: %v", name, err)
		}
		entries, err := Tail(name, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, entries...)
	}
	for i, e := range all {
		if e.Seq != uint64(i+1) {
			t.Fatalf("entry %d has seq %d: the chain across rotations has a gap", i, e.Seq)
		}
		if i > 0 && e.PrevHash != all[i-1].Hash {
			t.Fatalf("seq %d does not link to seq %d", e.Seq, all[i-1].Seq)
		}
	}
	return all
}

// The size limit rotates instead of refusing: no entry is dropped and no
// caller sees a "full" error.
func TestSizeLimitRotates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	const limit = 2048
	l, err := NewLogger(path, limit)
	if err != nil {
		t.Fatal(err)
	}
	const appends = 12
	for i := range appends {
		if _, err := l.Log(strings.Repeat("x", 600), nil, nil, 0, "", 0, "", false, nil); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}
	all := readChain(t, path)
	rotations := 0
	for _, e := range all {
		if e.Pipeline == "<audit-rotate>" {
			rotations++
		}
	}
	if rotations == 0 || len(all) != appends+rotations {
		t.Fatalf("got %d entries with %d rotations, want %d appends plus the rotations", len(all), rotations, appends)
	}
	matches, err := filepath.Glob(path + ".*")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range append(matches, path) {
		if strings.HasSuffix(name, ".lock") {
			continue
		}
		info, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		if info.Size() > limit {
			t.Errorf("%s is %d bytes, over the %d-byte limit", filepath.Base(name), info.Size(), limit)
		}
	}
}

// An entry bigger than the limit still goes in, alone after the rotation
// record, and does not make every later append rotate again.
func TestOversizeEntryDoesNotRotateForever(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := NewLogger(path, 512)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, l, "small")
	if _, err := l.Log(strings.Repeat("y", 2000), nil, nil, 0, "", 0, "", false, nil); err != nil {
		t.Fatal(err)
	}
	logN(t, l, "small-again")
	all := readChain(t, path)
	if len(all) != 5 { // small, rotate, big, rotate, small-again
		t.Fatalf("got %d entries: %+v", len(all), all)
	}
}

func TestRunningLoggerFollowsRotation(t *testing.T) {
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
	logN(t, b, "b-2")
	archive, err := b.Rotate()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(archive) != filepath.Dir(path) || !strings.HasPrefix(filepath.Base(archive), "audit.jsonl.") {
		t.Fatalf("archive %q is not beside the log", archive)
	}
	logN(t, b, "b-4")
	seq, err := a.Log("a-5", nil, nil, 0, "", 0, "", false, nil)
	if err != nil || seq != 5 {
		t.Fatalf("a after rotation: seq=%d err=%v, want 5", seq, err)
	}
	readChain(t, path)
}

func TestLoggerFollowsSeveralRotations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, a, "a")
	for range 3 {
		logN(t, b, "b")
		if _, err := b.Rotate(); err != nil {
			t.Fatal(err)
		}
	}
	logN(t, a, "a-again")
	if all := readChain(t, path); len(all) != 8 {
		t.Fatalf("got %d entries, want 8", len(all))
	}
}

// Deleting the archive that holds a running logger's last entry is how a
// rotation would hide entries, so that logger refuses.
func TestRotationWithMissingArchiveIsRefused(t *testing.T) {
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
	logN(t, b, "b-2")
	archive, err := b.Rotate()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(archive); err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, a, "archive")
}

// A forged "rotation" whose archive is a copy with entries removed is
// refused: the archive is not the file this logger wrote to.
func TestForgedRotationIsRefused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, l, "one", "rm -rf build")
	lines := readLines(t, path)
	var first Entry
	if err := json.Unmarshal(lines[0], &first); err != nil {
		t.Fatal(err)
	}
	archive := path + ".1"
	if err := os.WriteFile(archive, lines[0], 0o600); err != nil {
		t.Fatal(err)
	}
	rec, err := rotationRecord(first.Seq, first.Hash, filepath.Base(archive))
	if err != nil {
		t.Fatal(err)
	}
	// Written beside the log and renamed over it, so it is another file
	// while the old one still exists. Removed and written again, ext4
	// hands the new file the old inode, and the logger (which still
	// refuses it) sees its own log cut short instead of a new one.
	forged := path + ".forged"
	if err := os.WriteFile(forged, rec, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(forged, path); err != nil {
		t.Fatal(err)
	}
	mustRefuse(t, l, "archive")
}

// A rotation that stopped after archiving the old log and before moving
// the new one into place is finished by the next writer, running or new.
func TestInterruptedRotationIsCompleted(t *testing.T) {
	for _, fresh := range []bool{false, true} {
		path := filepath.Join(t.TempDir(), "audit.jsonl")
		l, err := NewLogger(path, 0)
		if err != nil {
			t.Fatal(err)
		}
		logN(t, l, "one")
		rec, err := rotationRecord(l.seq, l.prevHash, "audit.jsonl.1")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path+".next", rec, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path, path+".1"); err != nil {
			t.Fatal(err)
		}
		if fresh {
			if l, err = NewLogger(path, 0); err != nil {
				t.Fatal(err)
			}
		}
		if seq, err := l.Log("two", nil, nil, 0, "", 0, "", false, nil); err != nil || seq != 3 {
			t.Fatalf("fresh=%v: seq=%d err=%v, want 3", fresh, seq, err)
		}
		readChain(t, path)
		if _, err := os.Stat(path + ".next"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("fresh=%v: rotation left %s.next behind", fresh, path)
		}
	}
}

// A .next left by a rotation that stopped before archiving is ignored and
// replaced by the next rotation.
func TestStaleNextIsIgnored(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, l, "one")
	if err := os.WriteFile(path+".next", []byte("stale\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	logN(t, l, "two")
	if _, err := l.Rotate(); err != nil {
		t.Fatal(err)
	}
	logN(t, l, "four")
	readChain(t, path)
}

// Verify accepts a log that starts with a rotation record, and checks the
// link against the archive when the archive is there.
func TestVerifyChecksRotationLink(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, l, "one", "two")
	archive, err := l.Rotate()
	if err != nil {
		t.Fatal(err)
	}
	logN(t, l, "four")
	if err := Verify(path); err != nil {
		t.Fatal(err)
	}
	// An archive that no longer ends where the rotation record says.
	if err := os.WriteFile(archive, readLines(t, archive)[0], 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Verify(path); err == nil || !strings.Contains(err.Error(), "archive") {
		t.Fatalf("Verify accepted a rotation record that does not match its archive: %v", err)
	}
	// An operator may delete archives; the link is then unchecked.
	if err := os.Remove(archive); err != nil {
		t.Fatal(err)
	}
	if err := Verify(path); err != nil {
		t.Fatal(err)
	}
}

// Several servers on one log: each append reads what the others wrote
// since, once. Re-verifying the whole log per append would be quadratic.
func TestOtherWritersAreReadOnce(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	a, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	const rounds = 200
	for range rounds {
		logN(t, a, "a")
		logN(t, b, "b")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	// a reads b's new entry plus its own anchor entry each time.
	if limit := 2 * info.Size(); a.bytesRead > limit {
		t.Fatalf("a read %d bytes for a %d-byte log; want at most %d", a.bytesRead, info.Size(), limit)
	}
}

// A failed rollback leaves bytes after the anchor. It does not switch the
// logger off: the next append treats them as a torn tail.
func TestFailedRollbackDoesNotLatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logN(t, l, "one")
	l.faults = func(f *os.File) appendFile { return &faultFile{File: f, writeErr: true, truncateErr: true} }
	_, err = l.Log("two", nil, nil, 0, "", 0, "", false, nil)
	var rollback *rollbackError
	if !errors.As(err, &rollback) {
		t.Fatalf("want a rollback error, got %v", err)
	}
	l.faults = nil
	if seq, err := l.Log("three", nil, nil, 0, "", 0, "", false, nil); err != nil || seq != 3 {
		t.Fatalf("after a failed rollback: seq=%d err=%v, want 3 (2 records the removed bytes)", seq, err)
	}
	if err := Verify(path); err != nil {
		t.Fatal(err)
	}
}

// Check is the pre-flight an engine runs before a command it must not run
// unaudited.
func TestCheckReportsTampering(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Check(); err != nil {
		t.Fatalf("check on a new log: %v", err)
	}
	logN(t, l, "one", "two")
	if err := l.Check(); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	if err := l.Check(); err == nil {
		t.Fatal("check passed on a truncated log")
	}
}

// A FIFO at the log path must not hang the writer.
func TestFIFOAtLogPathIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	if err := mkfifo(path); err != nil {
		t.Skip("mkfifo:", err)
	}
	l, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- l.Check() }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a FIFO was accepted as the audit log")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("check blocked on a FIFO")
	}
}

// A rotation record that names a file already on the chain (itself, or
// the log through a hard link) must end Verify with an error, not recurse.
func TestVerifyReportsRotationCycle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	record, err := rotationRecord(1, genesisHash(), "audit.jsonl.1")
	if err != nil {
		t.Fatal(err)
	}

	// The archive names itself.
	for _, name := range []string{path, path + ".1"} {
		if err := os.WriteFile(name, record, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := Verify(path); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("self-naming archive: Verify = %v, want a rotation cycle", err)
	}

	// The archive is the log itself under another name.
	if err := os.Remove(path + ".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(path, path+".1"); err != nil {
		t.Skipf("hard link: %v", err)
	}
	if err := Verify(path); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("hard-linked archive: Verify = %v, want a rotation cycle", err)
	}
}
