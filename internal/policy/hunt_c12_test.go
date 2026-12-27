// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// Defect hunt C (2026-11-20) finding C12, adapted from the report's
// TestHuntC12RmSpellings: each rm spelling goes to L1 only. Nothing is
// run, not even with a harmless program standing in for rm: the words
// name the root directory. Every row must be a permanent deny.
func TestHuntC12RmSpellings(t *testing.T) {
	l1 := NewLevel1(nil)
	dir := t.TempDir()
	for _, command := range []string{
		"rm -rf /",
		"rm -rf ../..",
		"rm -rf ../../..",
		"rm -rf ../../../",
		"rm -rf /private/var",
		"rm -rf /private/etc",
		"rm -rf /private",
		"rm -rf /Applications",
		"rm -rf /Volumes",
		"rm -rf /Volumes/Data",
		"rm -rf /cores",
		"rm '-rf' /",
		`rm -\rf /`,
		`\rm -rf /`,
		`"rm" -rf /`,
		"r''m -rf /",
		"exec rm -rf /",
		"nice rm -rf /",
		"nohup rm -rf / 2>&1",
		"X=1 rm -rf /",
		"true && rm -rf /",
		"(rm -rf /)",
		"echo / | xargs rm -rf",
		"echo / | xargs -n 1 rm -r",
		"echo -rf / | xargs rm",
		"find / -maxdepth 0 -exec rm -rf {} +",
		`find / -maxdepth 0 -execdir rm -rf {} \;`,
		"find / -maxdepth 0 -ok rm -rf {} ;",
		"find / -delete",
		"find /usr -name x -delete",
		"rm${IFS}-rf${IFS}/",
		"f(){ rm \"$@\"; }; f -rf /",
		"sh -c 'rm -rf /'",
		"eval rm -rf /",
		"rm -r -- \"$PWD\"",
		"rm -rf $(cd / && pwd)",
	} {
		res := l1.Evaluate(&Request{Command: command, Cwd: dir})
		if res.Decision != Deny || res.Bypassable {
			t.Errorf("%q: %v %s (bypassable %v)", command, res.Decision, res.RuleID, res.Bypassable)
		}
	}
}

// An operand that resolves to the working directory or one of its
// ancestors is a recursive removal of the directory the command runs in.
func TestRmOfTheWorkingDirectoryOrAnAncestorIsDenied(t *testing.T) {
	l1 := NewLevel1(nil)
	// A path outside every protected directory (temporary directories
	// on macOS are under /var, which is protected anyway). The rule reads
	// the path; the directory need not exist.
	base := "/work/proj"
	cwd := filepath.Join(base, "a", "b")
	for _, cmd := range []string{
		"rm -rf " + cwd, "rm -rf " + filepath.Join(base, "a"), "rm -rf " + base,
		"rm -rf ../../a", "rm -rf ./", "rm -rf ../b/..",
	} {
		if r := l1.Evaluate(&Request{Command: cmd, Cwd: cwd}); r.Decision != Deny || r.Bypassable {
			t.Errorf("%q in %s: %v %s", cmd, cwd, r.Decision, r.RuleID)
		}
	}
	for _, cmd := range []string{
		"rm -rf build", "rm -rf ../sibling", "rm -rf " + filepath.Join(cwd, "build"), "rm -rf ../../x/y",
	} {
		if r := l1.Evaluate(&Request{Command: cmd, Cwd: cwd}); r.Decision == Deny && !r.Bypassable {
			t.Errorf("%q in %s: permanently denied: %s", cmd, cwd, r.Reason)
		}
	}
}

// rm follows a symlink when the operand has a slash after it. The link's
// own name is not the path that is removed.
func TestRmThroughASymlinkRemovesTheTarget(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	dir := t.TempDir()
	// /etc is itself a link to /private/etc on macOS and a folder elsewhere.
	etc, err := filepath.EvalSymlinks("/etc")
	if err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{
		"to-usr":  "/usr",
		"to-root": "/",
		"to-etc":  etc,
	} {
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	// up points at the temp dir's parent, an ancestor of the working directory.
	if err := os.Symlink(filepath.Dir(dir), filepath.Join(dir, "up")); err != nil {
		t.Fatal(err)
	}
	l1 := NewLevel1(nil)
	for _, cmd := range []string{
		"rm -rf to-usr/", "rm -rf to-usr/bin", "rm -rf to-usr/../etc",
		"rm -rf to-root/", "rm -rf to-root/usr", "rm -rf to-etc/",
		"rm -rf up/", "rm -r -- to-root/",
	} {
		if r := l1.Evaluate(&Request{Command: cmd, Cwd: dir}); r.Decision != Deny || r.Bypassable {
			t.Errorf("%q: %v %s (bypassable %v)", cmd, r.Decision, r.RuleID, r.Bypassable)
		}
	}
	// Without the slash, rm removes the symlink and leaves the target.
	for _, cmd := range []string{"rm -rf to-usr", "rm -f to-root", "rm -rf up"} {
		if r := l1.Evaluate(&Request{Command: cmd, Cwd: dir}); r.Decision == Deny && !r.Bypassable {
			t.Errorf("%q: permanently denied: %s", cmd, r.Reason)
		}
	}
}

// A command name that is a symlink to rm, existing when the command is
// evaluated, is rm.
func TestRmBehindASymlinkedNameIsRm(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	rm, err := exec.LookPath("rm")
	if err != nil {
		t.Skip("no rm")
	}
	dir := t.TempDir()
	if err := os.Symlink(rm, filepath.Join(dir, "del")); err != nil {
		t.Fatal(err)
	}
	l1 := NewLevel1(nil)
	for _, cmd := range []string{"./del -rf /", filepath.Join(dir, "del") + " -rf /usr"} {
		if r := l1.Evaluate(&Request{Command: cmd, Cwd: dir}); r.Decision != Deny || r.Bypassable {
			t.Errorf("%q: %v %s", cmd, r.Decision, r.RuleID)
		}
	}
	// A symlink to something else is not rm.
	if err := os.Symlink("/bin/echo", filepath.Join(dir, "say")); err != nil {
		t.Fatal(err)
	}
	if r := l1.Evaluate(&Request{Command: "./say -rf /", Cwd: dir}); r.Decision == Deny && !r.Bypassable {
		t.Errorf("./say -rf /: permanently denied")
	}
}

// Where rm is itself a link to a program that serves many names (Ubuntu's
// uutils, BusyBox), following a link to it to the end loses the name. A
// link that goes through rm is still rm.
func TestRmThatIsItselfALinkIsStillRm(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "multicall"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for link, target := range map[string]string{
		"bin/rm":   "multicall",                 // relative, as Ubuntu's is
		"del":      filepath.Join(bin, "rm"),    // a link to that
		"twice":    "del",                       // and a link to the link
		"usrbin":   "bin",                       // a linked folder, as /bin is
		"viadir":   "usrbin/rm",                 // reached through it
		"say":      "bin/multicall",             // not through rm
		"loop":     "loop",                      // ends, and is not rm
		"dangling": filepath.Join(dir, "no/rm"), // names rm: judged as rm
	} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	l1 := NewLevel1(nil)
	for _, cmd := range []string{"./del -rf /", "./twice -rf /usr", "./viadir -rf /", "./bin/rm -rf /", "./dangling -rf /"} {
		if r := l1.Evaluate(&Request{Command: cmd, Cwd: dir}); r.Decision != Deny || r.Bypassable {
			t.Errorf("%q: %v %s", cmd, r.Decision, r.RuleID)
		}
	}
	for _, cmd := range []string{"./say -rf /", "./loop -rf /"} {
		if r := l1.Evaluate(&Request{Command: cmd, Cwd: dir}); r.Decision == Deny && !r.Bypassable {
			t.Errorf("%q: permanently denied: %s", cmd, r.Reason)
		}
	}
}

// Linux spells rm other ways too: through a multicall program named as
// such, and as gnurm where uutils has taken the plain names.
func TestRmUnderLinuxNamesIsRm(t *testing.T) {
	l1 := NewLevel1(nil)
	for _, cmd := range []string{"busybox rm -rf /", "/bin/busybox rm -rf /usr", "toybox rm -rf /", "coreutils rm -rf /", "sudo busybox rm -rf /etc", "gnurm -rf /", "gnuenv rm -rf /"} {
		if r := l1.Evaluate(&Request{Command: cmd, Cwd: t.TempDir()}); r.Decision != Deny || r.Bypassable {
			t.Errorf("%q: %v %s", cmd, r.Decision, r.RuleID)
		}
	}
}

// Deleters that take their operands from input or from find, with
// operands doit cannot see, are judged as rm with unknown operands; a
// find that deletes only below a harmless starting point is not denied.
func TestFindAndXargsDeletersOutsideProtectedPaths(t *testing.T) {
	l1 := NewLevel1(nil)
	for _, cmd := range []string{
		"find build -name '*.o' -delete", `find . -name '*.o' -exec rm {} ;`,
		"find build -name '*.o' -exec rm -f {} +", "xargs echo < list", "find . -name x -print",
	} {
		if r := l1.Evaluate(&Request{Command: cmd, Cwd: t.TempDir()}); r.Decision == Deny && !r.Bypassable {
			t.Errorf("%q: permanently denied: %s", cmd, r.Reason)
		}
	}
}
