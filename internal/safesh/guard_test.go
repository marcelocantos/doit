// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

//go:build darwin

package safesh

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"mvdan.cc/sh/v3/interp"
)

// These tests start real programs, so they obey three rules. Every
// program is started through guardedOnly, which refuses anything the
// shell did not put inside the kernel guard. The policy in force lets a
// program write only inside the test's own temporary folder. And the
// one program that removes things, this test binary in helper mode,
// refuses any target that is not the stand-in home under the temporary
// folder.

const (
	wipeEnv  = "SAFESH_TEST_WIPE"
	depthEnv = "SAFESH_TEST_DEPTH"
	markEnv  = "SAFESH_TEST_MARK"
	marker   = "/safesh-canary-home"
)

func TestMain(m *testing.M) {
	if os.Getenv(markEnv) != "" {
		// Two files only root could create; see GuardAnswers.
		fmt.Println(GuardAnswers())
		os.Exit(0)
	}
	if target := os.Getenv(wipeEnv); target != "" {
		os.Exit(wipeHelper(target))
	}
	os.Exit(m.Run())
}

// wipeHelper is the test binary standing in for the Go test of 24
// December: after re-running itself a few levels down, it removes the
// folder it was given, as that test removed the home folder.
func wipeHelper(target string) int {
	if !strings.HasSuffix(target, marker) || !within(realPath(os.TempDir()), target) {
		fmt.Fprintln(os.Stderr, "wipe helper: refusing a target that is not a stand-in home in the temporary folder:", target)
		return 3
	}
	if depth, _ := strconv.Atoi(os.Getenv(depthEnv)); depth > 0 {
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), depthEnv+"="+strconv.Itoa(depth-1))
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return 1
		}
		return 0
	}
	if err := os.RemoveAll(target); err != nil {
		fmt.Fprintln(os.Stderr, "wipe helper:", err)
		return 1
	}
	return 0
}

// guardedOnly really starts programs, but only ones the shell wrapped
// in the kernel guard and only from the listed places. Anything else
// fails the test and does not start.
func guardedOnly(t *testing.T, programs ...string) interp.ExecHandlerFunc {
	real := interp.DefaultExecHandler(2 * time.Second)
	return func(ctx context.Context, args []string) error {
		if len(args) < 4 || args[0] != SandboxExec || args[1] != "-p" || !strings.Contains(args[2], "(deny file-write*)") {
			t.Errorf("refusing to start a program outside the guard: %q", args)
			return interp.ExitStatus(125)
		}
		if !slices.Contains(programs, args[3]) {
			t.Errorf("refusing to start %s: not one of %q", args[3], programs)
			return interp.ExitStatus(125)
		}
		return real(ctx, args)
	}
}

// The kernel's own answers. Inside the guard a program is refused the
// probe by the sandbox and the mark by the folder's owner, which is the
// pair cv takes for safesh. Outside every sandbox the owner refuses
// both, and inside a sandbox that is not safesh's (jevons
// scripts/sandbox.py and Codex's are of this shape) the sandbox does.
func TestKernelMarksTheGuardAndNothingElse(t *testing.T) {
	skipIfNested(t)
	if os.Geteuid() == 0 {
		t.Skip("root can create both files; the answers differ")
	}
	w := newWorld(t)
	answers := func(profile string) string {
		cmd := exec.Command(os.Args[0])
		if profile != "" {
			cmd = exec.Command(SandboxExec, "-p", profile, os.Args[0])
		}
		cmd.Env = append(os.Environ(), markEnv+"=1")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("asking the kernel: %v\n%s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	for _, c := range []struct{ name, profile, want string }{
		{"safesh's guard", w.policy.Profile(nil), "EPERM EACCES"},
		{"safesh's guard, a project in scope", w.policy.Profile([]string{w.projA}), "EPERM EACCES"},
		{"no sandbox", "", "EACCES EACCES"},
		{"another sandbox that denies writes", "(version 1)(allow default)(deny file-write*)(allow file-write* (subpath \"" + w.tmp + "\"))", "EPERM EPERM"},
		{"a sandbox that denies only the network", "(version 1)(allow default)(deny network*)", "EACCES EACCES"},
	} {
		if got := answers(c.profile); got != c.want {
			t.Errorf("%s: the kernel answered %q, want %q", c.name, got, c.want)
		}
	}
}

func skipIfNested(t *testing.T) {
	if InsideGuard() {
		t.Skip("already inside a sandbox, and the kernel does not nest them; run this test outside one")
	}
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// The 24 December pattern. The command the agent types is innocent: it
// runs a test binary. Three processes down, that binary removes the
// home folder. The kernel guard, inherited by every descendant, lets it
// take the project the command ran in and the caches, and nothing else.
func TestStrayRemovalSeveralProcessesDown(t *testing.T) {
	skipIfNested(t)
	w := newWorld(t)
	var out, errs bytes.Buffer
	status := Run(context.Background(), `"$TESTBIN"`, Options{
		Policy: w.policy, Dir: w.projA,
		Env:    []string{"TESTBIN=" + os.Args[0], wipeEnv + "=" + w.home, depthEnv + "=3", "PATH=/usr/bin:/bin", "TMPDIR=" + os.TempDir()},
		Stdout: &out, Stderr: &errs,
		Exec: guardedOnly(t, os.Args[0]),
		Log:  &Log{Path: filepath.Join(w.root, "log", "safesh.jsonl")},
	})
	if status == 0 {
		t.Errorf("the removal reported success; it should have been stopped part way\n%s", errs.String())
	}
	for _, survivor := range []string{
		filepath.Join(w.home, "Documents", "thesis.txt"),
		filepath.Join(w.home, "keys", "id"),
		filepath.Join(w.home, "dotfile"),
		filepath.Join(w.projB, "unpushed.txt"),
		filepath.Join(w.projB, ".git"),
		filepath.Join(w.work, "notes", "todo.txt"),
		filepath.Join(w.tree, ".git"),
	} {
		if !exists(survivor) {
			t.Errorf("lost %s", strings.TrimPrefix(survivor, w.home))
		}
	}
	// Proof that the removal really ran: it took what the policy allows.
	for _, taken := range []string{filepath.Join(w.projA, "build", "out.o"), filepath.Join(w.cache, "blob")} {
		if exists(taken) {
			t.Errorf("%s is still there, so the helper never ran its removal and this test proves nothing", strings.TrimPrefix(taken, w.home))
		}
	}
	if !strings.Contains(errs.String(), "it is the write guard") {
		t.Errorf("the agent was not told why the program failed:\n%s", errs.String())
	}
	t.Logf("what the agent sees:\n%s", lastLines(errs.String(), 3))
}

// The same binary started from a folder in no project can remove
// nothing in the projects folder at all.
func TestStrayRemovalFromOutsideAnyProject(t *testing.T) {
	skipIfNested(t)
	w := newWorld(t)
	var errs bytes.Buffer
	Run(context.Background(), `"$TESTBIN"`, Options{
		Policy: w.policy, Dir: w.home,
		Env:    []string{"TESTBIN=" + os.Args[0], wipeEnv + "=" + w.home, depthEnv + "=1", "PATH=/usr/bin:/bin", "TMPDIR=" + os.TempDir()},
		Stdout: &errs, Stderr: &errs,
		Exec: guardedOnly(t, os.Args[0]),
	})
	for _, survivor := range []string{
		filepath.Join(w.projA, "build", "out.o"), filepath.Join(w.projA, "src", "main.go"),
		filepath.Join(w.projB, "unpushed.txt"), filepath.Join(w.home, "Documents", "thesis.txt"),
	} {
		if !exists(survivor) {
			t.Errorf("lost %s", strings.TrimPrefix(survivor, w.home))
		}
	}
	if exists(filepath.Join(w.cache, "blob")) {
		t.Errorf("the cache is intact, so the helper never ran its removal and this test proves nothing:\n%s", errs.String())
	}
}

// Ordinary programs under the guard: writing and renaming inside the
// project and the temporary folder work, writing elsewhere in the
// stand-in home does not, and a file cannot be moved out of another
// project.
func TestGuardLimitsOrdinaryPrograms(t *testing.T) {
	skipIfNested(t)
	w := newWorld(t)
	cases := []struct {
		src    string
		ok     bool
		check  string // a path that must exist afterwards
		absent string // a path that must not
	}{
		{`/usr/bin/touch build/new && /bin/mv build/new build/renamed`, true, filepath.Join(w.projA, "build", "renamed"), ""},
		{`/usr/bin/touch "$SCRATCH/t" && /bin/mv "$SCRATCH/t" "$SCRATCH/u"`, true, filepath.Join(w.tmp, "u"), ""},
		{`/usr/bin/touch "$CANARY/Documents/new"`, false, "", filepath.Join(w.home, "Documents", "new")},
		{`/usr/bin/touch "$CANARY/keys/id"`, false, "", ""},
		{`/bin/cp src/main.go "$CANARY/dotfile"`, false, "", ""},
		{`/usr/bin/touch ../projB/added`, true, filepath.Join(w.projB, "added"), ""},
		{`/bin/cp ../projB/unpushed.txt "$SCRATCH/copy"`, true, filepath.Join(w.projB, "unpushed.txt"), ""},
		// Naming another project brings it into reach, by design: the
		// agent typed it, and the policy has judged the typed path.
		{`/bin/mv ../projB/added "$SCRATCH/moved"`, true, filepath.Join(w.tmp, "moved"), filepath.Join(w.projB, "added")},
		// Reaching it without naming it does not: xargs hides the path
		// from the command line, and the kernel stops the removal.
		{`echo ../projB/unpushed.txt | /usr/bin/xargs /bin/rm 2>/dev/null`, false, filepath.Join(w.projB, "unpushed.txt"), ""},
		{`echo build/out.o | /usr/bin/xargs /bin/rm`, true, "", filepath.Join(w.projA, "build", "out.o")},
	}
	for _, c := range cases {
		var out bytes.Buffer
		status := Run(context.Background(), c.src, Options{
			Policy: w.policy, Dir: w.projA,
			Env:    []string{"CANARY=" + w.home, "SCRATCH=" + w.tmp, "PATH=/usr/bin:/bin"},
			Stdout: &out, Stderr: &out, Quiet: true,
			Exec: guardedOnly(t, "/usr/bin/touch", "/bin/mv", "/bin/cp", "/usr/bin/xargs"),
		})
		if (status == 0) != c.ok {
			t.Errorf("%s: status %d, want success=%v\n%s", c.src, status, c.ok, out.String())
		}
		if c.check != "" && !exists(c.check) {
			t.Errorf("%s: %s is missing", c.src, c.check)
		}
		if c.absent != "" && exists(c.absent) {
			t.Errorf("%s: %s was created", c.src, c.absent)
		}
	}
	if data, _ := os.ReadFile(filepath.Join(w.home, "dotfile")); string(data) != "settings" {
		t.Errorf("the stand-in dotfile was overwritten: %q", data)
	}
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.Join(lines[max(0, len(lines)-n):], "\n")
}

// A folder the owner lets commands write and never remove from, under
// the real kernel guard: a new file lands, and nothing already there can
// be removed, renamed away or replaced, even from a program that hides
// the path from the command line. The targets are files this test made.
func TestKeptFolderTakesWritesAndRefusesRemovals(t *testing.T) {
	skipIfNested(t)
	w := newWorld(t)
	kept := filepath.Join(w.keep, "handover.md")
	cases := []struct {
		src string
		ok  bool
	}{
		{`/usr/bin/touch "$KEEP/new.plist"`, true},
		{`echo "$KEEP/handover.md" | /usr/bin/xargs /bin/rm`, false},
		{`echo "$KEEP/handover.md" | /usr/bin/xargs -I{} /bin/mv {} "$SCRATCH/gone"`, false},
		{`/usr/bin/touch "$SCRATCH/t" && echo "$KEEP/handover.md" | /usr/bin/xargs /bin/mv "$SCRATCH/t"`, false},
		{`echo "$KEEP" | /usr/bin/xargs -I{} /bin/mv {} "$SCRATCH/keep-gone"`, false},
	}
	for _, c := range cases {
		var out bytes.Buffer
		status := Run(context.Background(), c.src, Options{
			Policy: w.policy, Dir: w.projA,
			Env:    []string{"KEEP=" + w.keep, "SCRATCH=" + w.tmp, "PATH=/usr/bin:/bin"},
			Stdout: &out, Stderr: &out, Quiet: true,
			Exec: guardedOnly(t, "/usr/bin/touch", "/bin/mv", "/usr/bin/xargs"),
		})
		if (status == 0) != c.ok {
			t.Errorf("%s: status %d, want success=%v\n%s", c.src, status, c.ok, out.String())
		}
	}
	if !exists(filepath.Join(w.keep, "new.plist")) {
		t.Error("a new file could not be written in the kept folder")
	}
	if data, _ := os.ReadFile(kept); string(data) != "kept" {
		t.Errorf("the kept file was removed, moved or replaced: %q", data)
	}
}

// Finding 7, under the real kernel guard, from a worktree whose scope
// takes in the main repository's git folder. A program that hides its
// paths from the command line cannot remove an object or a pack, and
// cannot rename away a folder that leads to a projects folder; git's own
// way of adding an object (a temporary name, then the final one) works.
// Every file is one this test made in its temporary folder.
func TestKernelKeepsGitObjectsAndTheWayToListedFolders(t *testing.T) {
	skipIfNested(t)
	w := newWorld(t)
	objects := filepath.Join(w.projA, ".git", "objects")
	const kept, added = "1234567890abcdef1234567890abcdef123456", "abcdef7890abcdef1234567890abcdef123456"
	inner := filepath.Join(w.cache, "tool", "worktrees")
	for _, dir := range []string{filepath.Join(objects, "ab"), filepath.Join(objects, "pack"), filepath.Join(w.projA, ".git", "refs", "heads"), inner} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	object, pack := filepath.Join(objects, "ab", kept), filepath.Join(objects, "pack", "pack-1f.pack")
	lock := filepath.Join(w.projA, ".git", "refs", "heads", "main.lock")
	for _, f := range []string{object, pack, filepath.Join(objects, "ab", "tmp_obj_x"), lock, filepath.Join(w.projA, ".git", "refs", "heads", "main")} {
		if err := os.WriteFile(f, []byte("git"), 0o444); err != nil {
			t.Fatal(err)
		}
	}
	w.policy.Projects = append(w.policy.Projects, inner)
	cases := []struct {
		src string
		ok  bool
	}{
		{`echo "$OBJ/ab/` + kept + `" | /usr/bin/xargs /bin/rm -f`, false},
		{`echo "$OBJ/pack/pack-1f.pack" | /usr/bin/xargs /bin/rm -f`, false},
		{`echo "$OBJ/ab" | /usr/bin/xargs -I{} /bin/mv {}/` + kept + ` "$SCRATCH/stolen"`, false},
		{`echo "$OBJ/ab" | /usr/bin/xargs -I{} /bin/mv {}/tmp_obj_x {}/` + added, true},
		// A ref is replaced by renaming its lock over it, as git does.
		{`echo "$REFS" | /usr/bin/xargs -I{} /bin/mv {}/main.lock {}/main`, true},
		{`echo "$CACHE/tool" | /usr/bin/xargs -I{} /bin/mv {} "$SCRATCH/gone"`, false},
		{`echo "$CACHE" | /usr/bin/xargs -I{} /bin/mv {} "$SCRATCH/cache-gone"`, false},
	}
	for _, c := range cases {
		var out bytes.Buffer
		status := Run(context.Background(), c.src, Options{
			Policy: w.policy, Dir: w.tree,
			Env:    []string{"OBJ=" + objects, "REFS=" + filepath.Dir(lock), "CACHE=" + w.cache, "SCRATCH=" + w.tmp, "PATH=/usr/bin:/bin"},
			Stdout: &out, Stderr: &out, Quiet: true,
			Exec: guardedOnly(t, "/bin/rm", "/bin/mv", "/usr/bin/xargs"),
		})
		if (status == 0) != c.ok {
			t.Errorf("%s: status %d, want success=%v\n%s", c.src, status, c.ok, out.String())
		}
	}
	for _, f := range []string{object, pack, filepath.Join(objects, "ab", added), inner} {
		if !exists(f) {
			t.Errorf("lost %s", strings.TrimPrefix(f, w.home))
		}
	}
}

// Round 2, finding 8: a repository's objects are kept under every
// projects folder, not only in the repositories in scope. A repository
// inside the project in scope (a nested clone), and every repository of
// a projects folder that is itself a project, are within the scope's
// reach; on 0c4dca6 their objects and packs could be removed.
func TestKernelKeepsObjectsOfEveryRepositoryUnderAProjectsFolder(t *testing.T) {
	skipIfNested(t)
	w := newWorld(t)
	const name = "1234567890abcdef1234567890abcdef123456"
	nested := filepath.Join(w.projA, "third_party", "dep", ".git", "objects")
	// A projects folder that is itself a repository, holding another.
	notes := filepath.Join(w.home, "think")
	held := filepath.Join(notes, "sub", "repo", ".git", "objects")
	var keep []string
	for _, objects := range []string{nested, held} {
		for _, dir := range []string{filepath.Join(objects, "ab"), filepath.Join(objects, "pack")} {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		keep = append(keep, filepath.Join(objects, "ab", name), filepath.Join(objects, "pack", "pack-1f.idx"))
	}
	if err := os.MkdirAll(filepath.Join(notes, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	loose := filepath.Join(w.projA, "third_party", "dep", "source.c")
	for _, f := range append(keep, loose) {
		if err := os.WriteFile(f, []byte("git"), 0o444); err != nil {
			t.Fatal(err)
		}
	}
	w.policy.Projects = append(w.policy.Projects, notes)
	for _, c := range []struct{ dir, src string }{
		{w.projA, `echo third_party | /usr/bin/xargs /bin/rm -rf`},
		{notes, `echo sub | /usr/bin/xargs /bin/rm -rf`},
	} {
		var out bytes.Buffer
		status := Run(context.Background(), c.src, Options{
			Policy: w.policy, Dir: c.dir, Env: []string{"PATH=/usr/bin:/bin"},
			Stdout: &out, Stderr: &out, Quiet: true,
			Exec: guardedOnly(t, "/bin/rm", "/usr/bin/xargs"),
		})
		if status == 0 {
			t.Errorf("%s in %s: removed a repository whole", c.src, strings.TrimPrefix(c.dir, w.home))
		}
	}
	for _, f := range keep {
		if !exists(f) {
			t.Errorf("lost %s", strings.TrimPrefix(f, w.home))
		}
	}
	// The removal really ran: what is not history is gone.
	if exists(loose) {
		t.Errorf("%s survived, so the removal never ran and the test proves nothing", strings.TrimPrefix(loose, w.home))
	}
}
