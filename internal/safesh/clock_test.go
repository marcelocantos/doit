// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Signals are judged by the words, before anything that could send one
// is started. The starter here is a fake that records and starts
// nothing, so not one of these reaches a process whatever safesh decides.
func TestKillOfEveryProcessOrAForeignGroupNeverStarts(t *testing.T) {
	w := newWorld(t)
	for _, command := range []string{
		`kill -1`, `kill -- -1`, `kill -9 -1`, `kill -TERM -1`, `kill -1 -1`, `kill -s KILL -1`, `kill -n 9 -- -1`, `kill -0 -1`,
		`command kill -9 -1`, `builtin kill -9 -1`, `p=-1; kill -9 "$p"`, `kill 123 -1`, `kill -- -01`, `kill -9 4294967295`,
		`/bin/kill -9 -1`, `/bin/kill -- -1`, `/bin/kill -s KILL -- " -1"`, `/bin/kill -TERM -s 9 -1`,
		`env kill -9 -1`, `nohup kill -9 -1`, `timeout 5 /bin/kill -9 -1`,
		`kill 0`, `kill -- -0`, `/bin/kill 0`, `trap 'kill 0' EXIT; true`,
		`kill -TERM -- -12345`, `kill -- -12345`, `/bin/kill -TERM -- -12345`, `kill -9 123 -12345`,
	} {
		res := interpret(t, w, w.projA, command, false, nil)
		if res.status != RefusedStatus || len(res.calls) != 0 || !strings.Contains(res.stderr, "REFUSED") {
			t.Errorf("%s: status %d, started %q\n%s", command, res.status, res.calls, res.stderr)
		}
	}
	// What names processes one by one is as it was.
	for _, command := range []string{
		`kill 123`, `kill -1 123`, `kill -9 123 456`, `kill -s HUP 123`, `kill -0 -- 123`,
		`/bin/kill -HUP 123`, `/bin/kill -l`, `env kill 123`,
	} {
		res := interpret(t, w, w.projA, command, false, nil)
		if res.status != 0 || len(res.calls) != 1 {
			t.Errorf("%s: status %d, started %q\n%s", command, res.status, res.calls, res.stderr)
		}
	}
}

// watched is a watch over owner files of the test's own.
func watched(t *testing.T) (Files, string, *Watch) {
	t.Helper()
	root := realPath(t.TempDir())
	home := filepath.Join(root, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	files := ownerFiles(t, home, "version: 1\n", "version: 1\nlog: "+filepath.Join(root, "log", "safesh.jsonl")+"\n")
	w, _, err := NewWatch(files, home, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return files, home, w
}

func TestAWatchedFileThatVanishesIsAFault(t *testing.T) {
	for _, which := range []string{"folders", "policy"} {
		files, home, w := watched(t)
		path := files.Folders
		if which == "policy" {
			path = files.Policy
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if p, err := w.Current(); err == nil {
				t.Errorf("%s gone: a policy from %s is in force", which, p.Source)
			}
		}
		// A shell that starts without the file takes the default, as ever,
		// whatever that then makes of this test's home.
		if _, _, err := NewWatch(files, home, time.Now); err != nil && strings.Contains(err.Error(), "gone") {
			t.Errorf("%s gone at the start: %v", which, err)
		}
		// One started while work runs is told the file was there.
		if _, _, err := NewNestedWatch(files, home, time.Now, w.Present()); err == nil || !strings.Contains(err.Error(), "gone") {
			t.Errorf("%s gone before a nested shell started: %v", which, err)
		}
	}
}

func TestAShortBadSaveIsWaitedOut(t *testing.T) {
	files, _, w := watched(t)
	whole, err := os.ReadFile(files.Policy)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(files.Policy, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	saved := make(chan error)
	go func() {
		time.Sleep(300 * time.Millisecond)
		saved <- os.WriteFile(files.Policy, whole, 0o600)
	}()
	_, err = w.Current()
	if serr := <-saved; serr != nil {
		t.Fatal(serr)
	}
	if err != nil {
		t.Errorf("a save that took 300 ms: %v", err)
	}
	// One that stays bad refuses, after the wait and not without end.
	if err := os.WriteFile(files.Policy, []byte("version: 1\nnot_a_key: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if _, err := w.Current(); err == nil {
		t.Error("a faulty file is in force")
	}
	if took := time.Since(start); took < 500*time.Millisecond || took > 3*time.Second {
		t.Errorf("refused after %v", took)
	}
	// Once refused, the next judgement does not wait again.
	start = time.Now()
	w.Current()
	if took := time.Since(start); took > 200*time.Millisecond {
		t.Errorf("the second refusal took %v", took)
	}
}

// The clock judges from a goroutine of its own, beside jobs that write
// and open files. In process, so that the race detector watches it.
func TestHeldFilesAreJudgedWhileTheyAreWritten(t *testing.T) {
	root := realPath(t.TempDir())
	home, open := filepath.Join(root, "home"), filepath.Join(root, "open")
	for _, dir := range []string{home, open} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	log := filepath.Join(root, "log", "safesh.jsonl")
	files := ownerFiles(t, home, "version: 1\ntemp: ["+open+"]\n", "version: 1\nlog: "+log+"\n")
	w, policy, err := NewWatch(files, home, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	const spin = `for ((i=0;i<2000;i++)); do ((1)); done`
	var out, errs syncBuffer
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	status := make(chan int, 1)
	go func() {
		status <- Run(ctx, `x=payload
			for ((;;)); do declare -p x; `+spin+`; done >held &
			for ((;;)); do echo y >>each; `+spin+`; done &
			for ((;;)); do declare -p x; `+spin+`; done >quiet`,
			Options{Policy: policy, Watch: w, Dir: open, Env: []string{"PATH=/usr/bin:/bin"},
				Stdout: &out, Stderr: &errs, Exec: (&recorder{t: t, none: true}).exec, Log: &Log{Path: log}})
	}()
	size := func(name string) int64 {
		info, err := os.Stat(filepath.Join(open, name))
		if err != nil {
			return 0
		}
		return info.Size()
	}
	for deadline := time.Now().Add(5 * time.Second); size("held") == 0 || size("each") == 0 || size("quiet") == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("not writing: %s", errs.String())
		}
	}
	if err := os.WriteFile(files.Folders, []byte("version: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := <-status; got != RefusedStatus || ctx.Err() != nil {
		t.Errorf("status %d, %v\n%s", got, ctx.Err(), errs.String())
	}
	if !strings.Contains(errs.String(), "REFUSED") {
		t.Errorf("said %q", errs.String())
	}
}

func TestOldNoticesAreRemoved(t *testing.T) {
	folder := t.TempDir()
	old := time.Now().Add(-noticeKept - time.Hour)
	for name, when := range map[string]time.Time{"gone.jsonl": old, "gone.jsonl.42": old, "new.jsonl": time.Now(), "other.txt": old} {
		path := filepath.Join(folder, name)
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, when, when); err != nil {
			t.Fatal(err)
		}
	}
	pruneNotices(folder)
	var left []string
	entries, _ := os.ReadDir(folder)
	for _, e := range entries {
		left = append(left, e.Name())
	}
	if strings.Join(left, " ") != "new.jsonl other.txt" {
		t.Errorf("left %q", left)
	}
}
