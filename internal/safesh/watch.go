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
	// had are the folder list and policy file that have been there. One
	// that goes is a fault, not a reason to take the built-in default.
	had map[string]bool
}

// A save that is not atomic leaves a file gone, empty or half written for
// a moment. A reload that fails is tried again every reloadEvery for
// reloadPatience before what runs is refused.
const (
	reloadEvery    = 50 * time.Millisecond
	reloadPatience = time.Second
)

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
	w := &Watch{files: files, home: home, now: now, had: map[string]bool{}}
	w.load()
	return w, w.policy, w.err
}

// NewNestedWatch is NewWatch for a shell started while work is running:
// had names the files that must still be there, and a fault is waited
// out as a reload's is.
func NewNestedWatch(files Files, home string, now func() time.Time, had []string) (*Watch, *Policy, error) {
	w := &Watch{files: files, home: home, now: now, had: map[string]bool{}}
	for _, path := range had {
		if path == files.Folders || path == files.Policy {
			w.had[path] = true
		}
	}
	w.loadPatiently()
	return w, w.policy, w.err
}

// Present lists the folder list and policy file that have been there.
func (w *Watch) Present() []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []string
	for _, path := range []string{w.files.Folders, w.files.Policy} {
		if w.had[path] {
			out = append(out, path)
		}
	}
	return out
}

func (w *Watch) loadPatiently() {
	w.load()
	for end := time.Now().Add(reloadPatience); w.err != nil && time.Now().Before(end); {
		time.Sleep(reloadEvery)
		w.load()
	}
}

// load reads the files. The stamps are taken first, so that a change
// made while they are being read is seen at the next judgement. The
// caller holds the lock, or is the only one with w.
func (w *Watch) load() {
	w.paths = append(w.paths[:0], w.files.Folders, w.files.Policy, w.files.Grants)
	w.stamps = w.stamps[:0]
	for _, path := range w.paths {
		w.stamps = append(w.stamps, stampOf(path))
	}
	for i, path := range w.paths[:2] {
		if w.stamps[i].there {
			w.had[path] = true
		}
	}
	// The folder's stamp is taken before it is listed, so that a grant
	// written in between is seen at the next judgement.
	entries, _ := os.ReadDir(w.files.Grants)
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".yaml") {
			path := filepath.Join(w.files.Grants, e.Name())
			w.paths, w.stamps = append(w.paths, path), append(w.stamps, stampOf(path))
		}
	}
	w.policy, w.err = load(w.files, w.home, w.now(), w.had)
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
		// Once refused, each later judgement looks once.
		if w.err == nil {
			w.loadPatiently()
		} else {
			w.load()
		}
	}
	if w.err != nil {
		return nil, w.err
	}
	return w.policy, nil
}
