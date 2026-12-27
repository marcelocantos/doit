// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// A shell can run for as long as what a command line leaves running: a
// background loop outlives its line by hours. A policy read once at the
// start would let it go on writing under a grant that has run out or been
// taken back. So every judgement asks a Watch for the policy in force.

// Watch is the owner's policy, read again when it may have changed: a
// grant it holds has reached its time, or the folder list, the policy
// file, the grants folder or a grant file is not the one that was read.
type Watch struct {
	files Files
	home  string
	now   func() time.Time

	mu     sync.Mutex
	policy *Policy
	err    error
	paths  []string
	stamps []fileStamp
	// expires is the first time a grant in policy runs out; zero with
	// no grant.
	expires time.Time
}

// fileStamp is what changes when a file is rewritten, replaced, removed
// or given other permissions. The change time is the kernel's own: a
// program can set a modification time back, not that.
type fileStamp struct {
	there             bool
	dev, ino          uint64
	mode              uint32
	size, csec, cnsec int64
}

func stampOf(path string) fileStamp {
	var st unix.Stat_t
	if unix.Stat(path, &st) != nil {
		return fileStamp{}
	}
	return fileStamp{there: true, dev: uint64(st.Dev), ino: uint64(st.Ino), mode: uint32(st.Mode),
		size: st.Size, csec: int64(st.Ctim.Sec), cnsec: int64(st.Ctim.Nsec)}
}

// NewWatch loads the owner's files as Load does, and watches them.
func NewWatch(files Files, home string, now func() time.Time) (*Watch, *Policy, error) {
	w := &Watch{files: files, home: home, now: now}
	w.load()
	return w, w.policy, w.err
}

// load reads the files. The stamps are taken first, so that a change
// made while they are being read is seen at the next judgement. The
// caller holds the lock, or is the only one with w.
func (w *Watch) load() {
	w.paths = append(w.paths[:0], w.files.Folders, w.files.Policy, w.files.Grants)
	entries, _ := os.ReadDir(w.files.Grants)
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".yaml") {
			w.paths = append(w.paths, filepath.Join(w.files.Grants, e.Name()))
		}
	}
	w.stamps = w.stamps[:0]
	for _, path := range w.paths {
		w.stamps = append(w.stamps, stampOf(path))
	}
	w.policy, w.err = Load(w.files, w.home, w.now())
	w.expires = time.Time{}
	if w.err != nil {
		return
	}
	for _, g := range w.policy.Grants {
		if w.expires.IsZero() || g.Until.Before(w.expires) {
			w.expires = g.Until
		}
	}
}

// stale reports whether the policy read may no longer be the one in
// force. One that failed to load is always read again.
func (w *Watch) stale() bool {
	if w.err != nil || !w.expires.IsZero() && !w.now().Before(w.expires) {
		return true
	}
	for i, path := range w.paths {
		if stampOf(path) != w.stamps[i] {
			return true
		}
	}
	return false
}

// Current returns the policy in force now. An error means there is none:
// nothing may be judged by the one read before.
func (w *Watch) Current() (*Policy, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.stale() {
		w.load()
	}
	if w.err != nil {
		return nil, w.err
	}
	return w.policy, nil
}
