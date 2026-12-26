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

// The built-in default is a policy file like the owner's, and carries
// the folder rulings: worktrees are projects, and the rescue folder and
// LaunchAgents take writes but no removals.
func TestDefaultPolicyFileLoads(t *testing.T) {
	// A home that does not exist: the default's /var/folders holds the
	// test's own temporary folder, and no home may lie inside a folder
	// commands write.
	const home = "/Users/safesh-test-nobody"
	p, err := LoadPolicy(filepath.Join(home, PolicyFileName), home)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(p.Source, "built-in default") {
		t.Errorf("source %q", p.Source)
	}
	h := func(rel string) string { return filepath.Join(home, rel) }
	for _, want := range []string{h("work"), h("worktrees"), h(".t3/worktrees")} {
		if !slices.Contains(p.Projects, want) {
			t.Errorf("projects lack %s: %q", want, p.Projects)
		}
	}
	if !slices.Equal(p.Keep, []string{h(".t3-rescue"), h("Library/LaunchAgents")}) {
		t.Errorf("write_no_remove = %q", p.Keep)
	}
	if p.CheckWrite(h("Library/LaunchAgents/com.x.plist")) != nil || p.CheckRemove(h("Library/LaunchAgents/com.x.plist")) == nil {
		t.Error("LaunchAgents must take a write and refuse a removal")
	}
	if p.CheckWrite(h(".t3-rescue/lifeboat.log")) != nil || p.CheckRemove(h(".t3-rescue/kit")) == nil {
		t.Error("the rescue folder must take a write and refuse a removal")
	}
	// A projects folder inside a state folder keeps the projects rule.
	if got := p.Profile(nil); strings.Index(got, `(deny file-write-unlink (subpath "`+h("work")) < strings.Index(got, `(allow file-write* (subpath`) {
		t.Errorf("profile order:\n%s", got)
	}
	if p.CheckWrite(h(PolicyFileName)) == nil || p.CheckWrite(p.LogPath) == nil {
		t.Error("the default policy lets a command write the policy file or the log")
	}
	for _, u := range p.Unguarded {
		if !filepath.IsAbs(u.Program) {
			t.Errorf("unguarded program %q is not a path", u.Program)
		}
	}
	if len(p.PassThrough) != 0 || len(p.Commands) != 0 {
		t.Errorf("the default passes through or unguards a command: %+v %+v", p.PassThrough, p.Commands)
	}
}

const minimal = "version: 1\ntemp: [/tmp]\nlog: ~/Library/Logs/safesh/safesh.jsonl\n"

// A policy file with a fault is refused whole. Each of these would
// otherwise weaken the guard quietly.
func TestFaultyPolicyFilesAreRefused(t *testing.T) {
	home := realPath(t.TempDir())
	cases := []struct{ name, text, want string }{
		{"unknown key", minimal + "projets: [~/work]\n", "projets"},
		{"no version", "temp: [/tmp]\nlog: ~/l\n", "version"},
		{"not YAML", "version: [", ""},
		{"relative folder", minimal + "state: [work]\n", "not an absolute path"},
		{"the home folder writable", minimal + "state: ['~']\n", "home folder"},
		{"a folder above home writable", minimal + "projects: [" + filepath.Dir(home) + "]\n", "home folder"},
		{"the disk root writable", minimal + "temp: [/]\n", ""},
		{"program by name", minimal + "unguarded_programs: [{program: swift, reason: x}]\n", "not a name"},
		{"program without a reason", minimal + "unguarded_programs: [{program: /usr/bin/swift}]\n", "reason"},
		{"command without words", minimal + "unguarded_commands: [{project: ~/work/p, reason: x}]\n", "argv is empty"},
		{"command with a relative project", minimal + "unguarded_commands: [{project: p, argv: [make], reason: x}]\n", "not an absolute path"},
		{"pass-through that looks like the wrapper", minimal + "passthrough: [{command: \"eval 'x' < /dev/null && pwd -P >| /tmp/claude-1-cwd\"}]\n", "wrapper"},
		{"empty pass-through", minimal + "passthrough: [{command: ''}]\n", "empty"},
		{"log where commands write", "version: 1\ntemp: [/tmp]\nlog: /tmp/safesh.jsonl\n", "rewrite the log"},
		{"no log", "version: 1\ntemp: [/tmp]\n", "log"},
	}
	for _, c := range cases {
		p, err := ParsePolicy([]byte(c.text), home)
		if err == nil {
			t.Errorf("%s: accepted: %+v", c.name, p)
		} else if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not mention %q", c.name, err, c.want)
		}
	}
	if _, err := ParsePolicy([]byte(minimal), home); err != nil {
		t.Errorf("the minimal file is refused: %v", err)
	}
}

// The policy file must be one no guarded program can write: not inside
// a folder it opens, and not open to other accounts.
func TestPolicyFileACommandCouldWriteIsRefused(t *testing.T) {
	home := realPath(t.TempDir())
	dir := filepath.Join(home, ".config", "safesh")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "policy.yaml")
	write := func(text string, mode os.FileMode) {
		t.Helper()
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	write(minimal, 0o600)
	if p, err := LoadPolicy(path, home); err != nil || p.Source != path {
		t.Fatalf("a sound file is refused: %v", err)
	}
	write(minimal+"state: [~/.config]\n", 0o600)
	if _, err := LoadPolicy(path, home); err == nil || !strings.Contains(err.Error(), "lets commands write") {
		t.Errorf("a policy file inside a folder it opens: %v", err)
	}
	write(minimal, 0o666)
	if _, err := LoadPolicy(path, home); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Errorf("a world-writable policy file: %v", err)
	}
	write(minimal, 0o600)
	os.Chmod(dir, 0o777)
	if _, err := LoadPolicy(path, home); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
		t.Errorf("a policy file in a world-writable folder: %v", err)
	}
	os.Chmod(dir, 0o700)
	// A file that is there and cannot be read is a fault, not "no file".
	write(minimal, 0o000)
	if _, err := LoadPolicy(path, home); err == nil {
		t.Error("an unreadable policy file fell back to the default")
	}
}

// Kept paths: nothing inside is removed, no folder above is removed,
// and the kernel profile denies both after every allowance.
func TestKeptPathsAreNeverRemoved(t *testing.T) {
	w := newWorld(t)
	precious := filepath.Join(w.cache, "sessions")
	os.MkdirAll(precious, 0o755)
	w.policy.NeverRemove = []string{precious, filepath.Join(w.projA, "src")}
	for path, refused := range map[string]bool{
		filepath.Join(precious, "a.jsonl"):       true,
		precious:                                 true,
		filepath.Join(w.cache, "blob"):           false,
		filepath.Join(w.projA, "src", "main.go"): true,
		filepath.Join(w.projA, "build"):          false,
		filepath.Join(w.keep, "handover.md"):     true,
	} {
		if r := w.policy.CheckRemove(path); (r != nil) != refused {
			t.Errorf("remove %s: refused=%v, want %v", path, r != nil, refused)
		}
	}
	if w.policy.CheckWrite(filepath.Join(precious, "new.jsonl")) != nil || w.policy.CheckWrite(filepath.Join(w.keep, "new.md")) != nil {
		t.Error("a kept folder inside a writable one must still take writes")
	}
	if r := w.policy.CheckArgv(w.projA, []string{"find", w.cache, "-name", "*.tmp", "-delete"}); r == nil {
		t.Error("find -delete over a folder holding a kept path is allowed")
	}
	profile := w.policy.Profile([]string{w.projA})
	last := profile[strings.LastIndex(profile, "(deny file-write-unlink"):]
	for _, want := range []string{`(subpath "` + precious + `")`, `(subpath "` + w.keep + `")`, `(subpath "` + filepath.Join(w.projA, "src") + `")`,
		`(literal "` + w.cache + `")`, `(literal "` + w.projA + `")`, `(literal "` + w.home + `")`} {
		if !strings.Contains(last, want) {
			t.Errorf("the profile's last rule lacks %s:\n%s", want, last)
		}
	}
	if strings.Contains(profile[strings.LastIndex(profile, "(deny file-write-unlink"):], "(allow") {
		t.Errorf("an allowance follows the kept paths:\n%s", profile)
	}
}
