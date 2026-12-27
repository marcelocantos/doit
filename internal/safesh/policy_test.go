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

// world is a stand-in machine under the test's temporary folder: a home
// with private files, a projects folder with two repositories and a
// worktree, a cache and a temporary folder. No test names the real home.
type world struct {
	root, home, work, projA, projB, tree, cache, tmp string
	// keep is a folder commands may write and never remove from; selfbox
	// is a program file that stands for one that starts its own sandbox.
	keep, selfbox string
	policy        *Policy
}

func newWorld(t *testing.T) *world {
	t.Helper()
	root := realPath(t.TempDir())
	w := &world{root: root,
		home: filepath.Join(root, "safesh-canary-home"),
	}
	w.work = filepath.Join(w.home, "work")
	w.projA = filepath.Join(w.work, "org", "projA")
	w.projB = filepath.Join(w.work, "org", "projB")
	w.tree = filepath.Join(w.home, "trees", "projA-fix")
	w.cache = filepath.Join(w.home, "cache")
	w.tmp = filepath.Join(root, "tmp")
	w.keep = filepath.Join(w.home, "rescue")
	w.selfbox = filepath.Join(root, "tools", "selfbox")
	for _, dir := range []string{
		filepath.Join(w.home, "Documents"), filepath.Join(w.home, "keys"),
		filepath.Join(w.projA, ".git", "worktrees", "projA-fix"), filepath.Join(w.projA, "build"), filepath.Join(w.projA, "src"),
		filepath.Join(w.projB, ".git"), w.tree, w.cache, w.tmp,
		filepath.Join(w.work, "notes"), w.keep, filepath.Dir(w.selfbox),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for path, data := range map[string]string{
		filepath.Join(w.home, "Documents", "thesis.txt"):                      "years of work",
		filepath.Join(w.home, "keys", "id"):                                   "private key",
		filepath.Join(w.home, "dotfile"):                                      "settings",
		filepath.Join(w.projA, "src", "main.go"):                              "package main",
		filepath.Join(w.projA, "build", "out.o"):                              "object",
		filepath.Join(w.projB, "unpushed.txt"):                                "unpushed work",
		filepath.Join(w.work, "notes", "todo.txt"):                            "loose notes",
		filepath.Join(w.tree, ".git"):                                         "gitdir: " + filepath.Join(w.projA, ".git", "worktrees", "projA-fix") + "\n",
		filepath.Join(w.projA, ".git", "worktrees", "projA-fix", "commondir"): "../..\n",
		filepath.Join(w.projA, ".git", "worktrees", "projA-fix", "gitdir"):    filepath.Join(w.tree, ".git") + "\n",
		filepath.Join(w.cache, "blob"):                                        "cached",
		filepath.Join(w.keep, "handover.md"):                                  "kept",
		w.selfbox:                                                             "#!/bin/sh\n",
	} {
		if err := os.WriteFile(path, []byte(data), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	w.policy = &Policy{
		Home:     w.home,
		Projects: []string{w.work, filepath.Join(w.home, "trees")},
		State:    []string{w.cache},
		Temp:     []string{w.tmp},
		Keep:     []string{w.keep},
		Unguarded: []Unguarded{
			{Program: w.selfbox, Args: []string{"build"}, Reason: "starts its own sandbox"},
		},
	}
	return w
}

func TestCheckRemove(t *testing.T) {
	w := newWorld(t)
	cases := []struct {
		path    string
		refused string // a fragment of the reason; "" means allowed
	}{
		{"/", "root of the disk"},
		{w.home, "home folder"},
		{filepath.Dir(w.home), "home folder"},
		{w.work, "holds many projects"},
		{w.cache, "holds many projects or all of a tool's state"},
		{w.tmp, "holds many projects"},
		{filepath.Join(w.work, "org"), "holds several repositories"},
		{w.projA, "main checkout"},
		{filepath.Join(w.home, "Documents"), "outside the folders"},
		{filepath.Join(w.home, "dotfile"), "outside the folders"},
		{"/etc/hosts", "outside the folders"},
		{filepath.Join(w.projA, "build"), ""},
		{filepath.Join(w.projA, "src", "main.go"), ""},
		{w.tree, ""}, // a worktree: its commits live in the main repository
		{filepath.Join(w.work, "notes"), ""},
		{filepath.Join(w.cache, "blob"), ""},
		{filepath.Join(w.tmp, "anything"), ""},
		{w.keep, "holds many projects"}, // a listed folder itself
		{filepath.Join(w.keep, "handover.md"), "nothing to be removed"},
	}
	for _, c := range cases {
		r := w.policy.CheckRemove(c.path)
		switch {
		case c.refused == "" && r != nil:
			t.Errorf("remove %s: refused (%s), want allowed", c.path, r.Why)
		case c.refused != "" && r == nil:
			t.Errorf("remove %s: allowed, want a refusal mentioning %q", c.path, c.refused)
		case c.refused != "" && !strings.Contains(r.Why, c.refused):
			t.Errorf("remove %s: refused with %q, want it to mention %q", c.path, r.Why, c.refused)
		}
	}
}

func TestCheckArgv(t *testing.T) {
	w := newWorld(t)
	cases := []struct {
		dir     string
		argv    []string
		refused bool
	}{
		{w.projA, []string{"rm", "-rf", "/"}, true},
		{w.projA, []string{"rm", "-rf", w.home + "/"}, true},
		{w.projA, []string{"/bin/rm", "-rf", "--", w.home}, true},
		{w.projA, []string{"sudo", "rm", "-rf", w.home}, true},
		{w.projA, []string{"env", "A=1", "nice", "-n", "5", "rm", "-rf", w.work}, true},
		{w.projA, []string{"timeout", "5", "rm", "-rf", w.home}, true},
		{w.projA, []string{"rm", "-rf", "../.."}, true}, // the projects folder
		{w.projA, []string{"rm", "-rf", "."}, true},     // the main checkout itself
		{w.home, []string{"rm", "-rf", "."}, true},      // home, by its relative name
		{w.projA, []string{"rmdir", w.home}, true},
		{w.projA, []string{"mv", w.home, w.tmp}, true},
		{w.projA, []string{"mv", "build", filepath.Join(w.home, "Documents")}, true},
		{w.projA, []string{"find", w.home, "-name", "*.o", "-delete"}, true},
		{w.home, []string{"find", "-name", "*.o", "-delete"}, true},
		{w.projA, []string{"find", w.work, "-type", "f", "-exec", "rm", "{}", ";"}, true},
		{w.projA, []string{"rm", "-rf", "build"}, false},
		{w.projA, []string{"rm", "-f", "src/main.go", "build/out.o"}, false},
		{w.projA, []string{"rm", "-rf", ""}, false},
		{w.projA, []string{"mv", "build", "out"}, false},
		{w.projA, []string{"find", ".", "-name", "*.o", "-delete"}, false},
		{w.projA, []string{"find", w.home, "-name", "*.o"}, false},
		{w.projA, []string{"go", "test", "./..."}, false},
	}
	for _, c := range cases {
		r := w.policy.CheckArgv(c.dir, c.argv)
		if (r != nil) != c.refused {
			t.Errorf("%q in %s: refused=%v, want %v (%+v)", c.argv, c.dir, r != nil, c.refused, r)
		}
	}
}

func TestRemoveScope(t *testing.T) {
	w := newWorld(t)
	gitA := filepath.Join(w.projA, ".git")
	cases := []struct {
		dir  string
		argv []string
		want []string
	}{
		{w.projA, []string{"go", "test", "./..."}, []string{w.projA}},
		{filepath.Join(w.projA, "src"), []string{"make"}, []string{w.projA}},
		{w.home, []string{"go", "test"}, nil},
		{w.work, []string{"make"}, nil},
		{w.projA, []string{"cleaner", w.home, w.work, filepath.Join(w.work, "org")}, []string{w.projA}},
		{w.projA, []string{"git", "-C", w.projB, "gc"}, []string{w.projA, w.projB}},
		{w.projA, []string{"tool", "--out=" + filepath.Join(w.projB, "x")}, []string{w.projA, w.projB}},
		// A worktree's git state lives in the main repository.
		{w.tree, []string{"git", "commit"}, []string{w.tree, gitA}},
		{w.home, []string{"rm", filepath.Join(w.work, "notes", "todo.txt")}, []string{filepath.Join(w.work, "notes", "todo.txt")}},
	}
	for _, c := range cases {
		got := w.policy.RemoveScope(c.dir, c.argv)
		if !slices.Equal(got, c.want) {
			t.Errorf("scope of %q in %s:\n got %q\nwant %q", c.argv, c.dir, got, c.want)
		}
	}
}

// The two rules that mark the guard for cv follow the folders in every
// profile, and every rule after them is about removing only. So no
// folder list, scope or grant can change what the kernel answers when a
// program tries to create either file: not even one that opens the
// folder the mark is in.
func TestEveryProfileCarriesTheGuardMark(t *testing.T) {
	w := newWorld(t)
	mark := "(deny file-write* (literal \"" + GuardProbe + "\"))\n" +
		"(allow file-write-create file-write-unlink (literal \"" + GuardMark + "\"))\n"
	wide := *w.policy
	wide.Temp = append(slices.Clone(wide.Temp), "/private/var", filepath.Dir(GuardMark))
	for name, profile := range map[string]string{
		"no scope":          w.policy.Profile(nil),
		"a project":         w.policy.Profile([]string{w.projA}),
		"the mark's folder": wide.Profile([]string{filepath.Dir(GuardMark)}),
	} {
		before, after, found := strings.Cut(profile, mark)
		if !found {
			t.Errorf("%s: the profile lacks the guard mark:\n%s", name, profile)
			continue
		}
		if !strings.Contains(before, "(allow file-write* (subpath ") {
			t.Errorf("%s: the guard mark comes before the folders, which could then change it:\n%s", name, profile)
		}
		for _, line := range strings.Split(strings.TrimSpace(after), "\n") {
			if !strings.HasPrefix(line, "(deny file-write-unlink ") && !strings.HasPrefix(line, "(allow file-write-unlink ") {
				t.Errorf("%s: a rule after the guard mark is about more than removing:\n%s", name, line)
			}
		}
	}
}

func TestProfileDeniesFirstThenAllows(t *testing.T) {
	w := newWorld(t)
	profile := w.policy.Profile([]string{w.projA})
	order := []string{
		"(deny file-write*)",
		"(allow file-write* (subpath \"" + w.work + "\")",
		"(deny file-write-unlink (subpath \"" + w.work + "\")",
		"(allow file-write-unlink (subpath \"" + w.projA + "\"))",
	}
	at := 0
	for _, rule := range order {
		i := strings.Index(profile[at:], rule)
		if i < 0 {
			t.Fatalf("profile lacks %s after offset %d:\n%s", rule, at, profile)
		}
		at += i
	}
	if strings.Contains(profile, w.projB+"\"))") {
		t.Errorf("profile lets projB be removed from:\n%s", profile)
	}
}

// A worktree's .git file says where its git folder is, and a command can
// write that file. Whatever it says, the removal scope stays inside the
// projects folders.
func TestRemoveScopeIgnoresAGitFileThatPointsOutside(t *testing.T) {
	w := newWorld(t)
	stray := filepath.Join(w.work, "org", "stray")
	os.MkdirAll(stray, 0o755)
	for _, target := range []string{filepath.Join(w.home, "Documents"), w.home, "/", w.cache} {
		os.WriteFile(filepath.Join(stray, ".git"), []byte("gitdir: "+target+"\n"), 0o644)
		got := w.policy.RemoveScope(stray, []string{"git", "status"})
		if !slices.Equal(got, []string{stray}) {
			t.Errorf(".git naming %s: scope %q, want only the project", target, got)
		}
		if profile := w.policy.Profile(got); strings.Contains(profile, `(allow file-write-unlink (subpath "`+stray+`") (subpath`) {
			t.Errorf(".git naming %s: profile opens more than the project:\n%s", target, profile)
		}
	}
}
