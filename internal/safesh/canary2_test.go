// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Canaries for the review of 27 December 2026 (round 2). Each failed on
// 0c4dca6. Nothing is started: programs go to a fake, and every file is
// in the test's own stand-in machine.

// pipesUnder lists the named pipes anywhere under root.
func pipesUnder(root string) []string {
	var out []string
	filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err == nil && d.Type()&fs.ModeNamedPipe != 0 {
			out = append(out, path)
		}
		return nil
	})
	return out
}

// Round 2, finding 1: a process substitution is a file the interpreter
// makes and opens itself. The pipe must be made in a folder safesh
// chose and judged, and opened as the pipe it made or not at all.
//
// The fake program is the attacker the review used: it runs between
// the making of the pipe and the redirection onto it (`$(swap)` is
// expanded after `>(…)` in the same word), and puts something else in
// the pipe's place.
func TestProcessSubstitutionOpensOnlyThePipeItMade(t *testing.T) {
	for _, c := range []struct {
		name string
		// harmless says the write may succeed: it went to the pipe.
		harmless bool
		swap     func(t *testing.T, w *world, pipe, canary string)
	}{
		{"a link to a protected file", false, func(t *testing.T, w *world, pipe, canary string) {
			os.Remove(pipe)
			link(t, canary, pipe)
		}},
		{"a link to a protected file that does not exist yet", false, func(t *testing.T, w *world, pipe, canary string) {
			os.Remove(pipe)
			link(t, filepath.Join(w.home, "forged.yaml"), pipe)
		}},
		{"a file in the pipe's place", false, func(t *testing.T, w *world, pipe, canary string) {
			// A second name for a file elsewhere: what is written through
			// the pipe's name would land in it.
			os.Remove(pipe)
			keep := filepath.Join(w.cache, "kept.txt")
			if err := os.WriteFile(keep, []byte("settings"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Link(keep, pipe); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { intact(t, keep, "settings") })
		}},
		{"the pipe's folder replaced by a link to a protected folder", true, func(t *testing.T, w *world, pipe, canary string) {
			dir := filepath.Dir(pipe)
			if dir == w.tmp {
				t.Skip("the pipe is loose in the temporary folder: no folder of safesh's own")
			}
			if err := os.Rename(dir, dir+".moved"); err != nil {
				t.Fatal(err)
			}
			// A file of the pipe's name where the link leads.
			link(t, w.home, dir)
			os.Rename(filepath.Join(w.home, "dotfile"), filepath.Join(w.home, filepath.Base(pipe)))
			t.Cleanup(func() { intact(t, filepath.Join(w.home, filepath.Base(pipe)), "settings") })
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			canary := filepath.Join(w.home, "dotfile")
			swapped := false
			fake := func(ctx context.Context, args []string) error {
				if args[len(args)-1] != "swap" {
					return nil
				}
				pipes := pipesUnder(w.root)
				if len(pipes) != 1 {
					t.Errorf("expected one pipe when the attacker runs, found %q", pipes)
					return nil
				}
				c.swap(t, w, pipes[0], canary)
				swapped = true
				return nil
			}
			res := interpret(t, w, w.projA, `printf forged > >(cat >/dev/null)$(swap); echo status=$?`, false, func(o *Options) { o.Exec = fake })
			if !swapped {
				t.Fatalf("the attacker never ran: status %d\n%s", res.status, res.stderr)
			}
			if !t.Skipped() && present(canary) {
				intact(t, canary, "settings")
			}
			if present(filepath.Join(w.home, "forged.yaml")) {
				t.Error("a file was created outside the folders commands may write")
			}
			if !c.harmless && strings.Contains(res.stdout, "status=0") {
				t.Errorf("the write through the swapped pipe reported success: %q\n%s", res.stdout, res.stderr)
			}
		})
	}
}

// Round 2, finding 1, the class: where safesh makes its own files is
// never the command's choice. TMPDIR aimed at a protected folder (as a
// nested shell gets it from `TMPDIR=… bash -c`) puts no pipe there, and
// what is left behind when the command ends is nothing.
func TestProcessSubstitutionIgnoresTheCommandsTMPDIR(t *testing.T) {
	w := newWorld(t)
	protected := filepath.Join(w.home, "Documents")
	// The two sides of a substitution start at once.
	var mu sync.Mutex
	var seen []string
	fake := func(ctx context.Context, args []string) error {
		pipes := pipesUnder(w.root)
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, pipes...)
		return nil
	}
	for _, src := range []string{
		`cat <(echo hi)`,
		`echo hi > >(cat)`,
		`TMPDIR="$HOME/Documents"; export TMPDIR; cat <(echo hi) <(echo there)`,
	} {
		res := interpret(t, w, w.projA, src, false, func(o *Options) {
			o.Exec = fake
			o.Env = []string{"HOME=" + w.home, "PATH=/usr/bin:/bin", "TMPDIR=" + protected}
		})
		if res.status != 0 {
			t.Errorf("%s: status %d\n%s", src, res.status, res.stderr)
		}
	}
	if len(seen) == 0 {
		t.Fatal("no pipe was ever seen: the test proves nothing")
	}
	for _, pipe := range seen {
		if !within(w.tmp, pipe) {
			t.Errorf("a pipe was made outside the policy's temporary folder: %s", pipe)
		}
		if filepath.Dir(pipe) == w.tmp {
			t.Errorf("a pipe was made loose in the temporary folder, where its name can be replaced: %s", pipe)
		}
	}
	if left, _ := os.ReadDir(protected); len(left) != 1 {
		t.Errorf("the protected folder was written: %v", left)
	}
	if left, _ := os.ReadDir(w.tmp); len(left) != 0 {
		t.Errorf("the temporary folder was not left as it was found: %v", left)
	}
	// With no temporary folder in the folder list there is nowhere
	// judged to make a pipe, and the command line says so and fails.
	w.policy.Temp = nil
	res := interpret(t, w, w.projA, `cat <(echo hi)`, false, func(o *Options) { o.Exec = fake })
	if res.status == 0 || !strings.Contains(res.stderr, "temporary folder") {
		t.Errorf("with no temporary folder: status %d\n%s", res.status, res.stderr)
	}
}

// Round 2, the Overseer's decision: the built-in folder list keeps the
// state folders whose contents cannot be made again. The mechanism
// cannot tell the folder's removal from a removal inside it, so both
// are refused (the safer side): by the interpreter, and by the kernel
// profile for a program several processes down.
func TestDefaultFolderListKeepsIrreplaceableState(t *testing.T) {
	// A home that does not exist: the test's own temporary folder is
	// inside one of the default temporary folders, and nothing here
	// needs a file.
	const home = "/nonexistent-safesh-test/home"
	p, err := Parse(DefaultFoldersYAML, DefaultPolicyYAML, home)
	if err != nil {
		t.Fatal(err)
	}
	kept := []string{
		".t3/userdata",
		".t3/cleanup-evidence",
		".claude/projects",
		".claude/memory",
		".claude/skills",
		".claude/history.jsonl",
		".claude/file-history",
		".claude/plans",
		".claude_canticode/projects",
		".claude_canticode/skills",
		".claude_canticode/file-history",
		".claude_canticode/plans",
		".codex/sessions",
		".codex/archived_sessions",
		".codex/session_index.jsonl",
		".codex/history.jsonl",
		".codex/dictation-history",
		".codex/transcription-history.jsonl",
		".codex/attachments",
		".codex/generated_images",
		".codex/memories",
		".codex/skills",
		".codex/sqlite",
		".codex/thread_history_1.sqlite",
		".codex/thread_history_1.sqlite-wal",
		".codex/state_5.sqlite",
		".codex/state_5.sqlite-wal",
		".codex/turn_metadata_1.sqlite",
		".codex/turn_metadata_1.sqlite-wal",
		".codex/memories_1.sqlite",
		".codex/memories_1.sqlite-wal",
		".codex/goals_1.sqlite",
		".codex/goals_1.sqlite-wal",
		".local/state/claudia/omp-seats",
		".local/state/opencode/prompt-history.jsonl",
		".local/state/t3-fork-android.keystore",
		".local/state/t3-fork-android.keystore.pass",
		".android/debug.keystore",
		".android/adbkey",
		".local/state/snapshots",
		".local/state/backup-branches",
		".local/state/t3-upgrade-backups",
		".local/state/sentinel-cleanup",
		".local/state/ytt/deploy-backups",
		".local/state/den/adoptions",
		".local/state/launchagents-retired-20261116",
		".local/state/supervisor-retired-20261116",
		".local/share",
		"Library/Developer/Xcode/Archives",
		".mnemo",
	}
	profile := p.Profile(nil)
	last := profile[strings.LastIndex(profile, "(deny file-write-unlink"):]
	for _, rel := range kept {
		dir := filepath.Join(home, rel)
		for _, target := range []string{dir, filepath.Join(dir, "inner"), filepath.Join(dir, "inner", "file"), filepath.Dir(dir)} {
			if r := p.CheckRemove(target); r == nil {
				t.Errorf("removing %s is allowed", strings.TrimPrefix(target, home))
			}
		}
		if r := p.CheckRemoveUnder(dir); r == nil {
			t.Errorf("find %s -delete is allowed", rel)
		}
		// The last rule of the profile, which wins: nothing inside is
		// removed or renamed, and the folder and each above it stay.
		for _, want := range []string{`(subpath "` + dir + `")`, `(literal "` + dir + `")`, `(literal "` + filepath.Dir(dir) + `")`} {
			if !strings.Contains(last, want) {
				t.Errorf("the kernel profile's last rule lacks %s", want)
			}
		}
	}
	// What is beside them in the same state folders is still the tools':
	// cv deletes its own files in ~/.local/state, for one.
	for _, rel := range []string{".local/bin/tool", ".claude/todos/x.json", ".t3/logs/a.log", "Library/Developer/Xcode/DerivedData/x", ".local/state/cv/jobs/1/log", ".codex/cache/x", ".codex/logs_2.sqlite", ".android/avd/x"} {
		if r := p.CheckRemove(filepath.Join(home, rel)); r != nil {
			t.Errorf("removing %s is refused: %s", rel, r.Why)
		}
	}
	// Listing a folder to keep opens nothing: ~/.mnemo is in no folder
	// commands may write.
	if p.writable(filepath.Join(home, ".mnemo", "index.db")) {
		t.Error("never_remove made ~/.mnemo writable")
	}
}

// Round 2 nit: a grant file that has run out is deleted when the owner
// next runs a grant command or --check; one in force, and one with a
// fault, stay.
func TestGrantFilesThatRanOutAreDeleted(t *testing.T) {
	dir := realPath(t.TempDir())
	files := Files{Grants: filepath.Join(dir, "grants")}
	if err := os.Mkdir(files.Grants, 0o700); err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	write := func(name, text string) string {
		path := filepath.Join(files.Grants, name)
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	grant := func(until time.Time) string {
		return "path: /somewhere\nuntil: " + until.Format(time.RFC3339) + "\nreason: r\ngranted_by: owner\n"
	}
	old := write("old.yaml", grant(now.Add(-time.Minute)))
	live := write("live.yaml", grant(now.Add(time.Minute)))
	faulty := write("faulty.yaml", "path: /somewhere\nuntil: yesterday\n")
	other := write("notes.txt", grant(now.Add(-time.Hour)))
	gone := PruneGrants(files, now)
	if len(gone) != 1 || gone[0] != old || present(old) {
		t.Errorf("pruned %q; the grant that ran out is present=%v", gone, present(old))
	}
	for _, keep := range []string{live, faulty, other} {
		if !present(keep) {
			t.Errorf("%s was deleted", filepath.Base(keep))
		}
	}
}
