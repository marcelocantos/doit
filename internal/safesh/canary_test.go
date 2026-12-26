// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Canaries for the review of 27 December 2026 (round 1). Each failed on
// fbec90a. Nothing is started: programs go to the recorder, and every
// file is in the test's own stand-in machine.

func link(t *testing.T, target, at string) {
	t.Helper()
	if err := os.Symlink(target, at); err != nil {
		t.Fatal(err)
	}
}

func intact(t *testing.T, path, want string) {
	t.Helper()
	if data, err := os.ReadFile(path); err != nil || string(data) != want {
		t.Errorf("%s was changed: %q, %v", path, data, err)
	}
}

// Finding 1: the path judged must be the path used. The kernel follows
// symbolic links one element at a time, a dangling link included, and
// applies ".." to the folder the link led to.
func TestRedirectIsJudgedOnTheFileItWouldOpen(t *testing.T) {
	w := newWorld(t)
	secret := filepath.Join(w.home, "forged.yaml") // does not exist; the home folder is read-only
	link(t, secret, filepath.Join(w.tmp, "g"))
	link(t, filepath.Join(w.home, "Documents"), filepath.Join(w.tmp, "l"))
	link(t, filepath.Join(w.tmp, "loop2"), filepath.Join(w.tmp, "loop1"))
	link(t, filepath.Join(w.tmp, "loop1"), filepath.Join(w.tmp, "loop2"))
	cases := []struct{ name, src, path string }{
		{"dangling link", `printf forged > "$TMPDIR/g"`, secret},
		{"dangling link, append", `echo forged >> "$TMPDIR/g"`, secret},
		{"dot-dot after a link", `echo x > "$TMPDIR/l/../dotfile"`, filepath.Join(w.home, "dotfile")},
		{"cd through a link", `cd "$TMPDIR/l" && echo x > ../dotfile`, filepath.Join(w.home, "dotfile")},
		{"mv onto dot-dot after a link", `mv build/out.o "$TMPDIR/l/../dotfile"`, filepath.Join(w.home, "dotfile")},
		{"mv onto a dangling link", `mv build/out.o "$TMPDIR/g"`, secret},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := interpret(t, w, w.projA, c.src, true, nil)
			if res.status != RefusedStatus || !strings.Contains(res.stderr, c.path) {
				t.Errorf("status %d, want %d naming %s\nstderr: %s", res.status, RefusedStatus, c.path, res.stderr)
			}
		})
	}
	if present(secret) {
		t.Errorf("a file was forged through the dangling link: %s", secret)
	}
	intact(t, filepath.Join(w.home, "dotfile"), "settings")
	// A loop of links resolves nowhere: refused, not followed.
	if res := interpret(t, w, w.projA, `echo x > "$TMPDIR/loop1"`, true, nil); res.status == 0 {
		t.Errorf("a write through a loop of links succeeded")
	}
	// The ordinary case still works, and through a link into a folder
	// commands may write.
	link(t, filepath.Join(w.projA, "build"), filepath.Join(w.tmp, "ok"))
	res := interpret(t, w, w.projA, `echo fine > "$TMPDIR/ok/new.txt" && echo more >> "$TMPDIR/ok/../build/new.txt" && echo t > /dev/null`, true, nil)
	if res.status != 0 {
		t.Fatalf("status %d: %s", res.status, res.stderr)
	}
	intact(t, filepath.Join(w.projA, "build", "new.txt"), "fine\nmore\n")
}

// Finding 1, the sweep: a removal that names a folder through a link
// (a trailing slash follows it), and one whose ".." the kernel applies
// after following a link.
func TestRemovalIsJudgedOnTheEntryItWouldRemove(t *testing.T) {
	w := newWorld(t)
	link(t, w.projB, filepath.Join(w.tmp, "l"))
	cases := []struct{ name, dir, src, path string }{
		{"rm of a link with a trailing slash", w.projA, `rm -rf "$TMPDIR/l/"`, w.projB},
		{"rm of a link's dot", w.projA, `rm -rf "$TMPDIR/l/."`, w.projB},
		{"mv of a link with a trailing slash", w.projA, `mv "$TMPDIR/l/" "$TMPDIR/gone"`, w.projB},
		{"dot-dot after cd through a link", w.projA, `cd "$TMPDIR/l" && rm -rf ../projA`, w.projA},
		{"dot-dot after a link", w.projA, `rm -rf "$TMPDIR/l/../projA"`, w.projA},
		{"find with an option before the path", w.projA, `find -x "$HOME" -name '*.txt' -delete`, w.home},
		{"find -f", w.projA, `find -f "$HOME" -name x -delete`, w.home},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := interpret(t, w, c.dir, c.src, true, nil)
			if res.status != RefusedStatus || !strings.Contains(res.stderr, "remove "+c.path+"\n") {
				t.Errorf("status %d, want %d for %s\nstderr: %s", res.status, RefusedStatus, c.path, res.stderr)
			}
		})
	}
	// The link itself, with no slash, is an entry in the temporary folder.
	res := interpret(t, w, w.projA, `rm "$TMPDIR/l"`, false, nil)
	if res.status != 0 || len(res.calls) != 1 {
		t.Errorf("removing the link itself: status %d, calls %q\n%s", res.status, res.calls, res.stderr)
	}
}

// Finding 2: only the listed program as the first word runs outside the
// guard. Behind any wrapper, or after a word that only looks like an
// assignment, the command is guarded: the wrapper's own reading of its
// arguments is not modelled where a mistake would open the guard.
func TestOnlyTheListedProgramItselfRunsUnguarded(t *testing.T) {
	w := newWorld(t)
	onPath := func(o *Options) { o.Env = append(o.Env, "PATH="+filepath.Dir(w.selfbox)+":/usr/bin:/bin") }
	for _, src := range []string{
		`env -S "/usr/bin/touch /x/y" selfbox build`,
		`nice /tmp/a=b/x selfbox build`,
		`env A=1 nice selfbox build`,
		`env selfbox build`,
		`nohup selfbox build`,
		`sandbox-exec -p '(version 1)(allow default)' selfbox build`,
	} {
		res := interpret(t, w, w.projA, src, false, onPath)
		if len(res.calls) != 1 || res.calls[0][0] != SandboxExec {
			t.Errorf("%s: started outside the guard: %q", src, res.calls)
		}
		for _, e := range res.events {
			if e.Kind == "unguarded" {
				t.Errorf("%s: logged as unguarded", src)
			}
		}
	}
	// Reached through a link, the program started is the file that was
	// judged, not the name that led to it.
	link(t, w.selfbox, filepath.Join(w.tmp, "sb"))
	res := interpret(t, w, w.projA, `"$TMPDIR/sb" build`, false, onPath)
	if len(res.calls) != 1 || !slices.Contains(res.calls[0], w.selfbox) || slices.Contains(res.calls[0], filepath.Join(w.tmp, "sb")) {
		t.Errorf("a listed program reached through a link was not started by its real path: %q", res.calls)
	}
}

// Finding 2, the removal check: the words a wrapper will run are seen
// through `env -S`, and a word with "=" in it is an assignment only
// after env or sudo.
func TestRemovalCheckSeesThroughWrappers(t *testing.T) {
	w := newWorld(t)
	for _, src := range []string{
		`env -S "rm -rf $HOME"`,
		`env -S"rm -rf $HOME"`,
		`env -i A=1 rm -rf "$HOME"`,
		`sudo -u root A=1 rm -rf "$HOME"`,
		`nice -n 5 rm -rf "$HOME"`,
		`timeout -s KILL 5 rm -rf "$HOME"`,
		`env -C /tmp rm -rf "$HOME"`,
	} {
		res := interpret(t, w, w.projA, src, true, nil)
		if res.status != RefusedStatus {
			t.Errorf("%s: status %d, want %d\n%s", src, res.status, RefusedStatus, res.stderr)
		}
	}
}

// Finding 5: a refusal is never silent and never exits 0, wherever in
// the command line it happens, and the message goes to safesh's own
// standard error, which the command cannot redirect.
func TestARefusalIsAlwaysLoudAndNeverZero(t *testing.T) {
	w := newWorld(t)
	for _, src := range []string{
		`( rm -rf "$HOME" ); echo after`,
		`x=$(rm -rf "$HOME"); echo after`,
		`rm -rf "$HOME" & wait; echo after`,
		`rm -rf "$HOME" 2>/dev/null; echo after`,
		`{ rm -rf "$HOME"; } 2>/dev/null || echo after`,
		`( echo x > ~/dotfile ) 2>/dev/null; echo after`,
		`echo x > ~/dotfile || true`,
		`if ! rm -rf "$HOME"; then echo after; fi`,
		`rm -rf "$HOME" || true`,
	} {
		res := interpret(t, w, w.projA, src, true, nil)
		if res.status != RefusedStatus {
			t.Errorf("%s: status %d, want %d", src, res.status, RefusedStatus)
		}
		if !strings.Contains(res.stderr, "REFUSED") {
			t.Errorf("%s: the refusal was not on safesh's standard error: %q", src, res.stderr)
		}
		if strings.Contains(res.stdout, "after") {
			t.Errorf("%s: the command line went on after the refusal: %q", src, res.stdout)
		}
	}
	intact(t, filepath.Join(w.home, "dotfile"), "settings")
}

// Finding 3: the built-in policy lets nothing out of the guard.
func TestDefaultsLetNothingOutOfTheGuard(t *testing.T) {
	p, err := Parse(DefaultFoldersYAML, DefaultPolicyYAML, "/Users/safesh-test-nobody")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Unguarded)+len(p.Commands)+len(p.PassThrough) != 0 {
		t.Errorf("the default policy starts something outside the guard: %+v %+v %+v", p.Unguarded, p.Commands, p.PassThrough)
	}
}

// Finding 3, the rule: a program in a folder guarded programs can write
// is never exempt, listed or not, because a guarded program could have
// replaced it.
func TestAListedProgramACommandCouldReplaceStaysGuarded(t *testing.T) {
	w := newWorld(t)
	tool := filepath.Join(w.cache, "bin", "tool")
	fakeMake := filepath.Join(w.tmp, "make")
	os.MkdirAll(filepath.Dir(tool), 0o755)
	for _, f := range []string{tool, fakeMake} {
		if err := os.WriteFile(f, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	w.policy.Unguarded = append(w.policy.Unguarded, Unguarded{Program: tool, Reason: "listed, but in the cache"})
	w.policy.Commands = []UnguardedCommand{{Project: w.projA, Argv: []string{"make", "gate"}, Reason: "gate"}}
	res := interpret(t, w, w.projA, `"$CACHE/bin/tool" x; PATH="$TMPDIR:$PATH" make gate`, false, func(o *Options) {
		o.Env = append(o.Env, "CACHE="+w.cache)
	})
	if len(res.calls) != 2 {
		t.Fatalf("calls %q", res.calls)
	}
	for _, c := range res.calls {
		if c[0] != SandboxExec {
			t.Errorf("a program a guarded command could replace ran outside the guard: %q", c)
		}
	}
}

// Finding 7: the projects folder that is itself a repository is a
// project, so git's own renames in it are in scope.
func TestAProjectsFolderThatIsARepositoryIsAProject(t *testing.T) {
	w := newWorld(t)
	think := filepath.Join(w.home, "think")
	os.MkdirAll(filepath.Join(think, ".git"), 0o755)
	os.MkdirAll(filepath.Join(think, "notes"), 0o755)
	w.policy.Projects = append(w.policy.Projects, think)
	if got := w.policy.ProjectRoot(filepath.Join(think, "notes")); got != think {
		t.Errorf("ProjectRoot = %q, want %q", got, think)
	}
	if scope := w.policy.RemoveScope(think, []string{"git", "commit"}); !slices.Contains(scope, think) {
		t.Errorf("scope %q lacks %s", scope, think)
	}
	if r := w.policy.CheckRemove(think); r == nil {
		t.Error("the projects folder itself may be removed")
	}
}

// Finding 7: no folder on the way to a listed folder can be renamed
// away, and a repository's objects cannot be removed, by any program.
func TestProfileKeepsListedFoldersAndGitObjects(t *testing.T) {
	w := newWorld(t)
	inner := filepath.Join(w.cache, "tool", "worktrees")
	w.policy.Projects = append(w.policy.Projects, inner)
	profile := w.policy.Profile(w.policy.RemoveScope(w.tree, nil))
	for _, want := range []string{
		`(literal "` + filepath.Join(w.cache, "tool") + `")`,
		`(literal "` + w.cache + `")`,
		`(literal "` + inner + `")`,
	} {
		if !strings.Contains(profile, want) {
			t.Errorf("profile does not keep %s:\n%s", want, profile)
		}
	}
	if !strings.Contains(profile, "/objects/") || !strings.Contains(profile, "regex") {
		t.Errorf("profile does not keep the repository's objects:\n%s", profile)
	}
	git := filepath.Join(w.projA, ".git")
	os.MkdirAll(filepath.Join(git, "objects", "ab"), 0o755)
	os.MkdirAll(filepath.Join(git, "refs", "heads"), 0o755)
	os.WriteFile(filepath.Join(git, "index.lock"), nil, 0o644)
	for _, src := range []string{`rm -rf "$GIT"`, `rm -rf "$GIT/objects"`, `rm -rf "$GIT/refs"`, `rm "$GIT/packed-refs"`,
		`rm -rf "$GIT/objects/ab"`, `mv "$GIT/refs/heads" "$TMPDIR/x"`, `find "$GIT" -delete`, `rm -rf "$GIT/logs/refs/stash"`} {
		res := interpret(t, w, w.tree, src, true, func(o *Options) { o.Env = append(o.Env, "GIT="+git) })
		if res.status != RefusedStatus {
			t.Errorf("%s: status %d, want %d", src, res.status, RefusedStatus)
		}
	}
	// A stale lock is the one thing agents do remove there by hand.
	res := interpret(t, w, w.tree, `rm -f "$GIT/index.lock"`, false, func(o *Options) { o.Env = append(o.Env, "GIT="+git) })
	if res.status != 0 || len(res.calls) != 1 {
		t.Errorf("removing a stale lock: status %d, calls %q\n%s", res.status, res.calls, res.stderr)
	}
}

// Finding 10: a shell that is already inside a sandbox applies no guard
// of its own, and the log says so.
func TestInheritedGuardIsLogged(t *testing.T) {
	w := newWorld(t)
	res := interpret(t, w, w.projA, `go build ./...; go vet ./...`, false, func(o *Options) { o.Inherited = true })
	n := 0
	for _, e := range res.events {
		if e.Kind == "inherited" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d inherited events, want one for the run: %+v", n, res.events)
	}
}

// A path with a character the profile language might read differently
// never reaches a profile.
func TestProfileTakesNoControlCharacters(t *testing.T) {
	w := newWorld(t)
	odd := filepath.Join(w.work, "org", "odd\n\")(allow file-write*)(\"")
	os.MkdirAll(filepath.Join(odd, ".git"), 0o755)
	profile := w.policy.Profile(w.policy.RemoveScope(odd, nil))
	if strings.Contains(profile, "odd") {
		t.Errorf("a path with a control character is in the profile:\n%s", profile)
	}
	quoted := filepath.Join(w.work, "org", `q"uo\te`)
	os.MkdirAll(filepath.Join(quoted, ".git"), 0o755)
	profile = w.policy.Profile(w.policy.RemoveScope(quoted, nil))
	if !strings.Contains(profile, `q\"uo\\te`) {
		t.Errorf("a quote or backslash in a path is not escaped:\n%s", profile)
	}
}
