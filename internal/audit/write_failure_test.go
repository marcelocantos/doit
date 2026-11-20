// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// 🎯T43: a failed write leaves seq and prev_hash where they were, and the
// next successful write continues a chain that verifies. A directory at
// the log path rejects the write even for root (ported from
// fix/doit-safety).
func TestLogFailedWritePreservesChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := NewLogger(path, 0)
	if err != nil {
		t.Fatal(err)
	}
	logEntry := func() (uint64, error) { return l.Log("test", nil, nil, 0, "", 0, "", false, nil) }
	if _, err := logEntry(); err != nil {
		t.Fatal(err)
	}
	seq, hash := l.seq, l.prevHash
	saved := path + ".saved"
	if err := os.Rename(path, saved); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := logEntry(); err == nil {
		t.Fatal("expected write error")
	}
	if l.seq != seq || l.prevHash != hash {
		t.Error("failed write advanced chain state")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(saved, path); err != nil {
		t.Fatal(err)
	}
	if next, err := logEntry(); err != nil || next != seq+1 {
		t.Fatalf("retry got seq=%d err=%v, want %d", next, err, seq+1)
	}
	if err := Verify(path); err != nil {
		t.Fatalf("chain after retry: %v", err)
	}
}

// faultFile writes a real prefix of the entry, then reports a short write
// or an error, or fails the sync, and can refuse the rollback truncate.
type faultFile struct {
	*os.File
	writeErr     bool // report an error after writing half
	syncErr      bool // write everything, then fail the sync
	truncateErr  bool // refuse to roll back
	syncFailures int
}

func (f *faultFile) Write(data []byte) (int, error) {
	if f.syncErr {
		return f.File.Write(data)
	}
	n, err := f.File.Write(data[:len(data)/2])
	if err != nil {
		return n, err
	}
	if f.writeErr {
		return n, io.ErrUnexpectedEOF
	}
	return n, nil // short write without an error
}

func (f *faultFile) Sync() error {
	if f.syncErr && f.syncFailures == 0 {
		f.syncFailures++
		return errors.New("injected sync failure")
	}
	return f.File.Sync()
}

func (f *faultFile) Truncate(size int64) error {
	if f.truncateErr {
		return errors.New("injected truncate failure")
	}
	return f.File.Truncate(size)
}

func TestPartialAuditWriteRollsBack(t *testing.T) {
	for _, fault := range []faultFile{{}, {writeErr: true}, {syncErr: true}} {
		t.Run(fmt.Sprintf("%+v", fault), func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "audit.jsonl")
			l, err := NewLogger(path, 0)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := l.Log("before", nil, nil, 0, "", 0, "", false, nil); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
			if err != nil {
				t.Fatal(err)
			}
			fault.File = f
			err = appendEntry(&fault, []byte("partial entry\n"), int64(len(before)))
			if closeErr := f.Close(); closeErr != nil {
				t.Fatal(closeErr)
			}
			var rollback *rollbackError
			if err == nil || errors.As(err, &rollback) {
				t.Fatalf("want a rolled-back append failure, got %v", err)
			}
			after, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(before) {
				t.Fatalf("failed append left bytes: %q", after[len(before):])
			}
			if _, err := l.Log("after", nil, nil, 0, "", 0, "", false, nil); err != nil {
				t.Fatal(err)
			}
			if err := Verify(path); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// When the rollback itself fails the tail is unknown, so the error says
// so and the logger refuses to extend it.
func TestFailedRollbackIsReported(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	err = appendEntry(&faultFile{File: f, writeErr: true, truncateErr: true}, []byte("partial entry\n"), 0)
	var rollback *rollbackError
	if !errors.As(err, &rollback) {
		t.Fatalf("want a rollback error, got %v", err)
	}
}

// Two loggers in one process (two engines, or two MCP sessions in one
// host) append concurrently to one file; the chain must stay linear.
func TestConcurrentLoggersKeepOneChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	var loggers []*Logger
	for range 2 {
		l, err := NewLogger(path, 0)
		if err != nil {
			t.Fatal(err)
		}
		loggers = append(loggers, l)
	}
	const perWriter = 25
	var wg sync.WaitGroup
	for i := range 4 {
		l := loggers[i%len(loggers)]
		wg.Go(func() {
			for range perWriter {
				if _, err := l.Log("concurrent", nil, nil, 0, "", 0, "", false, nil); err != nil {
					t.Errorf("log: %v", err)
				}
			}
		})
	}
	wg.Wait()
	if err := Verify(path); err != nil {
		t.Fatalf("concurrent writers forked the chain: %v", err)
	}
	entries, err := Tail(path, 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 4*perWriter {
		t.Fatalf("got %d entries, want %d", len(entries), 4*perWriter)
	}
}
