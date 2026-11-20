// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// Verify reads the audit log and checks the hash chain integrity.
// Returns nil if the chain is valid, or an error describing the first violation.
//
// A log that starts with a rotation record continues the chain of the
// archive it names. When that archive is present, its whole chain is
// checked, including the archives it in turn names, and its last entry
// must be the one the record follows. An archive an operator has deleted
// cannot be checked, and Verify then covers this file only.
func Verify(path string) error {
	return verifyPath(path, nil)
}

// verifyPath checks the log at path. seen holds the files already on this
// rotation chain: one that names itself, through a hard link or a repeated
// archive, is a cycle. os.SameFile identifies a file across renames on
// every platform.
func verifyPath(path string, seen []os.FileInfo) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("read audit log: %w", err)
	}
	for _, earlier := range seen {
		if os.SameFile(earlier, info) {
			return fmt.Errorf("audit rotation cycle at %s", filepath.Base(path))
		}
	}
	seen = append(seen, info)

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read audit log: %w", err)
	}

	lines := splitLines(data)
	if len(lines) == 0 {
		return nil // empty log is valid
	}

	expectedPrev := genesisHash()
	var prevSeq uint64

	for i, line := range lines {
		var entry Entry
		if err := json.Unmarshal(line, &entry); err != nil {
			return fmt.Errorf("line %d: invalid JSON: %w", i+1, err)
		}

		if i == 0 && entry.RotatedFrom != "" && entry.Seq > 0 {
			if err := checkArchiveLink(path, entry, seen); err != nil {
				return fmt.Errorf("line 1: %w", err)
			}
			prevSeq, expectedPrev = entry.Seq-1, entry.PrevHash
		}

		// Check sequence.
		if entry.Seq != prevSeq+1 {
			return fmt.Errorf("line %d: sequence gap: expected %d, got %d", i+1, prevSeq+1, entry.Seq)
		}

		// Check prev_hash chain. Hash fields come from the log file and may be
		// empty, truncated, or non-hex; never slice them to a fixed width.
		if entry.PrevHash != expectedPrev {
			return fmt.Errorf("line %d: prev_hash mismatch: expected %s, got %s", i+1, hashPrefix(expectedPrev), hashPrefix(entry.PrevHash))
		}

		// Recompute and check hash.
		computed := computeHash(entry)
		if entry.Hash != computed {
			return fmt.Errorf("line %d: hash mismatch: expected %s, got %s", i+1, hashPrefix(computed), hashPrefix(entry.Hash))
		}

		expectedPrev = entry.Hash
		prevSeq = entry.Seq
	}

	return nil
}

// checkArchiveLink checks that the archive a rotation record names, when
// it exists, is itself a valid chain and ends with the entry the record follows.
func checkArchiveLink(path string, record Entry, seen []os.FileInfo) error {
	name := record.RotatedFrom
	if name != filepath.Base(name) || name == "." || name == ".." {
		return fmt.Errorf("rotation record names an invalid archive %q", name)
	}
	f, err := os.Open(filepath.Join(filepath.Dir(path), name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open archive %s: %w", name, err)
	}
	defer f.Close()
	archivePath := filepath.Join(filepath.Dir(path), name)
	if err := verifyPath(archivePath, seen); err != nil {
		return fmt.Errorf("archive %s: %w", name, err)
	}
	info, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat archive %s: %w", name, err)
	}
	var l Logger
	start, end, err := l.lastLine(f, info.Size())
	if err != nil {
		return err
	}
	if end != info.Size() {
		return fmt.Errorf("archive %s ends with an incomplete line", name)
	}
	last, err := l.readEntry(f, start, end)
	if err != nil {
		return fmt.Errorf("archive %s: %w", name, err)
	}
	if last.Seq+1 != record.Seq || last.Hash != record.PrevHash {
		return fmt.Errorf("rotation record does not follow the last entry of archive %s (seq %d)", name, last.Seq)
	}
	return nil
}

// hashPrefixLen is how many characters of a hash to include in a mismatch
// error. Untrusted log fields are often shorter than this.
const hashPrefixLen = 16

func hashPrefix(s string) string {
	if len(s) > hashPrefixLen {
		return s[:hashPrefixLen] + "..."
	}
	if s == "" {
		return "(empty)"
	}
	return s
}

// Tail returns the last n entries from the audit log.
// Malformed entries are skipped; a non-nil error is returned if any were
// encountered, allowing callers to surface a warning to the user.
func Tail(path string, n int) ([]Entry, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read audit log: %w", err)
	}

	lines := splitLines(data)
	if n > len(lines) {
		n = len(lines)
	}

	var skipped int
	entries := make([]Entry, 0, n)
	for _, line := range lines[len(lines)-n:] {
		var entry Entry
		if err := json.Unmarshal(line, &entry); err != nil {
			skipped++
			continue
		}
		entries = append(entries, entry)
	}
	return entries, malformedEntries(skipped)
}

// MalformedEntriesError reports rows skipped while reading an audit log.
// A call that returns this warning can still return valid rows.
type MalformedEntriesError struct {
	Count int
}

func (e *MalformedEntriesError) Error() string {
	return fmt.Sprintf("skipped %d malformed audit log entries", e.Count)
}

func malformedEntries(count int) error {
	if count == 0 {
		return nil
	}
	return &MalformedEntriesError{Count: count}
}
