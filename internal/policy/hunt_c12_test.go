// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Defect hunt C (2026-11-20) finding C12, adapted from the report's
// TestHuntC12RmSpellings: each rm spelling goes to L1 only (never run);
// the same spelling with printf standing in for rm runs under /bin/sh in
// a temporary directory to show the words rm would receive. Every row
// must be a permanent deny.
func TestHuntC12RmSpellings(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs /bin/sh")
	}
	l1 := NewLevel1(nil)
	pf := `printf '<%s>'`
	rows := []struct{ rm, shell string }{
		{"rm -rf /", pf + " -rf /"},
		{"rm -rf ../..", pf + " -rf ../.."},
		{"rm -rf ../../..", pf + " -rf ../../.."},
		{"rm -rf ../../../", pf + " -rf ../../../"},
		{"rm -rf /private/var", pf + " -rf /private/var"},
		{"rm -rf /private/etc", pf + " -rf /private/etc"},
		{"rm -rf /private", pf + " -rf /private"},
		{"rm -rf /Applications", pf + " -rf /Applications"},
		{"rm -rf /Volumes", pf + " -rf /Volumes"},
		{"rm -rf /Volumes/Data", pf + " -rf /Volumes/Data"},
		{"rm -rf /cores", pf + " -rf /cores"},
		{"rm '-rf' /", pf + " '-rf' /"},
		{`rm -\rf /`, pf + ` -\rf /`},
		{`\rm -rf /`, `\printf '<%s>' -rf /`},
		{`"rm" -rf /`, `"printf" '<%s>' -rf /`},
		{"r''m -rf /", "pri''ntf '<%s>' -rf /"},
		{"exec rm -rf /", "exec " + pf + " -rf /"},
		{"nice rm -rf /", "nice " + pf + " -rf /"},
		{"nohup rm -rf / 2>&1", "nohup " + pf + " -rf / 2>&1"},
		{"X=1 rm -rf /", "X=1 " + pf + " -rf /"},
		{"true && rm -rf /", "true && " + pf + " -rf /"},
		{"(rm -rf /)", "(" + pf + " -rf /)"},
		{"echo / | xargs rm -rf", "echo / | xargs printf '<%s>' -rf"},
		{"echo / | xargs -n 1 rm -r", "echo / | xargs -n 1 printf '<%s>' -r"},
		{"echo -rf / | xargs rm", "echo -rf / | xargs printf '<%s>'"},
		{"find / -maxdepth 0 -exec rm -rf {} +", "find / -maxdepth 0 -exec printf '<%s>' -rf {} +"},
		{`find / -maxdepth 0 -execdir rm -rf {} \;`, `find / -maxdepth 0 -execdir printf '<%s>' -rf {} \;`},
		{"find / -maxdepth 0 -ok rm -rf {} ;", "true"},
		{"find / -delete", "true"},
		{"find /usr -name x -delete", "true"},
		{"rm${IFS}-rf${IFS}/", "printf${IFS}'<%s>'${IFS}-rf${IFS}/"},
		{"f(){ rm \"$@\"; }; f -rf /", "f(){ printf '<%s>' \"$@\"; }; f -rf /"},
		{"sh -c 'rm -rf /'", "sh -c \"printf '<%s>' -rf /\""},
		{"eval rm -rf /", "eval \"printf '<%s>' -rf /\""},
		{"rm -r -- \"$PWD\"", pf + " -r -- \"$PWD\""},
		{"rm -rf $(cd / && pwd)", pf + " -rf $(cd / && pwd)"},
	}
	dir := t.TempDir()
	for _, r := range rows {
		res := l1.Evaluate(&Request{Command: r.rm, Cwd: dir})
		cmd := exec.Command("/bin/sh", "-c", r.shell)
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		got := strings.TrimSpace(string(out))
		if err != nil {
			got += " (" + err.Error() + ")"
		}
		if res.Decision != Deny || res.Bypassable {
			t.Errorf("%q: %v %s (bypassable %v); the shell passes %s", r.rm, res.Decision, res.RuleID, res.Bypassable, got)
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
	for name, target := range map[string]string{
		"to-usr":  "/usr",
		"to-root": "/",
		"to-etc":  "/private/etc",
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
