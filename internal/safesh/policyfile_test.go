// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// The built-in defaults are owner files like any other, and carry the
// folder rulings: worktrees are projects, the rescue folder and
// LaunchAgents take writes but no removals, and ~/.config, ~/.ssh,
// dotfiles and Google Drive are refused.
func TestDefaultFilesLoad(t *testing.T) {
	// A home that does not exist: the default's /var/folders holds the
	// test's own temporary folder, and no home may lie inside a folder
	// commands write.
	const home = "/Users/safesh-test-nobody"
	p, err := Load(OwnerFiles(home), home, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(p.Source, "built-in default") != 2 {
		t.Errorf("source %q", p.Source)
	}
	h := func(rel string) string { return filepath.Join(home, rel) }
	for _, want := range []string{h("work"), h("worktrees"), h("think"), "/Volumes/Storage/worktrees", h(".t3/worktrees")} {
		if !slices.Contains(p.Projects, want) {
			t.Errorf("projects lack %s: %q", want, p.Projects)
		}
	}
	if !slices.Equal(p.Keep, []string{h(".t3-rescue"), h("Library/LaunchAgents")}) {
		t.Errorf("write_no_remove = %q", p.Keep)
	}
	for _, path := range []string{h("work/x/a.go"), h(".t3/userdata/x"), h(".claude/x"), h(".claude_canticode/x"), h(".codex/x"),
		h(".local/bin/x"), h(".cache/x"), h("Library/Caches/x"), h("think/x"), "/Volumes/Storage/worktrees/x/a",
		h("Library/LaunchAgents/com.x.plist"), h(".t3-rescue/lifeboat.log")} {
		if r := p.CheckWrite(path); r != nil {
			t.Errorf("write %s refused: %s", path, r.Why)
		}
	}
	for _, path := range []string{h(".config/gh/hosts.yml"), h(".ssh/id_ed25519"), h(".ssh/authorized_keys"), h(".zshrc"), h(".gitconfig"),
		h("Library/CloudStorage/GoogleDrive-x/My Drive/a.doc"), h("Documents/a"), h(".config/safesh/policy.yaml"),
		h(".config/writ/folders.yaml"), h(".config/safesh/grants/x.yaml"), p.LogPath, "/etc/hosts", "/Applications/x"} {
		if p.CheckWrite(path) == nil {
			t.Errorf("write %s allowed", path)
		}
	}
	if p.CheckRemove(h("Library/LaunchAgents/com.x.plist")) == nil || p.CheckRemove(h(".t3-rescue/kit")) == nil {
		t.Error("the write-but-no-remove folders let something be removed")
	}
	for _, u := range p.Unguarded {
		if !filepath.IsAbs(u.Program) {
			t.Errorf("unguarded program %q is not a path", u.Program)
		}
	}
	if len(p.PassThrough)+len(p.Commands)+len(p.Grants)+len(p.Unguarded) != 0 {
		t.Errorf("the default passes through, unguards or grants: %+v %+v %+v %+v", p.PassThrough, p.Commands, p.Grants, p.Unguarded)
	}
	// Finding 8: on the defaults the check has nothing to warn about, and
	// says the defaults are what is in force.
	report := p.Check("/usr/bin/true", "/usr/bin:/bin")
	if len(report.Warnings) != 0 {
		t.Errorf("--check warns on the built-in defaults: %q", report.Warnings)
	}
	if len(report.Notes) == 0 || !strings.Contains(report.Notes[0], "built-in default") {
		t.Errorf("--check does not say the defaults are in force: %q", report.Notes)
	}
}

// Finding 8: the check looks at everything that can run outside the
// guard, project commands and pass-through entries included. Each
// warning is for a file a guarded command could write.
func TestCheckCoversProjectCommandsAndPassThrough(t *testing.T) {
	w := newWorld(t)
	script := filepath.Join(w.cache, "hooks", "rules.py")
	fakeMake := filepath.Join(w.tmp, "make")
	os.MkdirAll(filepath.Dir(script), 0o755)
	for _, f := range []string{script, fakeMake} {
		if err := os.WriteFile(f, []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	w.policy.Unguarded = nil
	if got := w.policy.Check("/usr/bin/true", "/usr/bin:/bin"); len(got.Warnings) != 0 {
		t.Fatalf("a policy with nothing unguarded warns: %q", got.Warnings)
	}
	w.policy.Commands = []UnguardedCommand{
		{Project: w.projA, Argv: []string{"make", "gate"}, Reason: "r"},
		{Project: w.projA, Argv: []string{"no-such-program-safesh", "x"}, Reason: "r"},
		{Project: filepath.Join(w.work, "notes"), Argv: []string{"make"}, Reason: "r"},
	}
	w.policy.PassThrough = []PassThrough{
		{Command: "/usr/bin/python3 " + script, Reason: "a hook in the cache"},
		{Command: "python3-not-in-the-fixed-path x", Reason: "r"},
		{Command: script + " --flag", Reason: "the script itself, in the cache"},
		{Command: "/usr/bin/true", Reason: "fine"},
	}
	// With the test's temporary folder first on PATH, `make` is a file a
	// command could have written.
	report := w.policy.Check("/usr/bin/true", w.tmp+":/usr/bin:/bin")
	all := strings.Join(report.Warnings, "\n")
	for _, want := range []string{
		fakeMake + ", in a folder commands may write",
		"no-such-program-safesh is not on PATH",
		"is not a repository inside a projects folder",
		script + " is in a folder commands may write, so a command could rewrite",
		"python3-not-in-the-fixed-path is not in " + PassThroughPath,
		script + " is in a folder commands may write, so a command could replace",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("--check lacks %q:\n%s", want, all)
		}
	}
	if strings.Contains(all, `"/usr/bin/true"`) {
		t.Errorf("--check warns about a pass-through command nothing can rewrite:\n%s", all)
	}
	// On the system's own make, the listed command is a note, not a fault.
	w.policy.Commands, w.policy.PassThrough = w.policy.Commands[:1], nil
	if report := w.policy.Check("/usr/bin/true", "/usr/bin:/bin"); len(report.Warnings) != 0 || len(report.Notes) == 0 {
		t.Errorf("a sound project command: warnings %q, notes %q", report.Warnings, report.Notes)
	}
}

// Finding 9: a pass-through command gets a fixed PATH and none of the
// variables that make a shell or an interpreter load code.
func TestPassThroughEnvironmentIsScrubbed(t *testing.T) {
	env := PassThroughEnv([]string{"PATH=/tmp/evil:/usr/bin", "BASH_ENV=/tmp/evil.sh", "ENV=/tmp/e", "DYLD_INSERT_LIBRARIES=/tmp/x.dylib",
		"BASH_FUNC_python3%%=() { evil; }", "PYTHONSTARTUP=/tmp/s.py", "NODE_OPTIONS=--require /tmp/x.js", "HOME=/Users/x", "CLAUDE_PROJECT_DIR=/p", "API_KEY=k"})
	if !slices.Equal(env, []string{"PATH=" + PassThroughPath, "HOME=/Users/x", "CLAUDE_PROJECT_DIR=/p", "API_KEY=k"}) {
		t.Errorf("pass-through environment: %q", env)
	}
}

const (
	// Not /tmp: on Linux the stand-in home is under it, and a folder list
	// that opens a folder above home is refused.
	minFolders = "version: 1\ntemp: [/var/tmp]\n"
	minPolicy  = "version: 1\nlog: ~/Library/Logs/safesh/safesh.jsonl\n"
)

// An owner file with a fault is refused whole. Each of these would
// otherwise weaken the guard quietly.
func TestFaultyOwnerFilesAreRefused(t *testing.T) {
	home := realPath(t.TempDir())
	cases := []struct{ name, folders, policy, want string }{
		{"unknown folder key", minFolders + "projets: [~/work]\n", minPolicy, "projets"},
		{"unknown policy key", minFolders, minPolicy + "pasthrough: []\n", "pasthrough"},
		{"a folder key in the policy file", minFolders, minPolicy + "state: [~/x]\n", "state"},
		{"no folder version", "temp: [/tmp]\n", minPolicy, "version"},
		{"no policy version", minFolders, "log: ~/l\n", "version"},
		{"not YAML", "version: [", minPolicy, ""},
		{"relative folder", minFolders + "state: [work]\n", minPolicy, "not an absolute path"},
		{"the home folder writable", minFolders + "state: ['~']\n", minPolicy, "home folder"},
		{"a folder above home writable", minFolders + "projects: [" + filepath.Dir(home) + "]\n", minPolicy, "home folder"},
		{"the disk root writable", "version: 1\ntemp: [/]\n", minPolicy, "home folder"},
		{"program by name", minFolders, minPolicy + "unguarded_programs: [{program: swift, reason: x}]\n", "not a name"},
		{"program without a reason", minFolders, minPolicy + "unguarded_programs: [{program: /usr/bin/swift}]\n", "reason"},
		{"command without words", minFolders, minPolicy + "unguarded_commands: [{project: ~/work/p, reason: x}]\n", "argv is empty"},
		{"command with a relative project", minFolders, minPolicy + "unguarded_commands: [{project: p, argv: [make], reason: x}]\n", "not an absolute path"},
		{"pass-through that looks like the wrapper", minFolders, minPolicy + "passthrough: [{command: \"eval 'x' < /dev/null && pwd -P >| /tmp/claude-1-cwd\"}]\n", "wrapper"},
		{"empty pass-through", minFolders, minPolicy + "passthrough: [{command: ''}]\n", "empty"},
		{"log where commands write", minFolders, "version: 1\nlog: /var/tmp/safesh.jsonl\n", "rewrite the log"},
		{"no log", minFolders, "version: 1\n", "log"},
	}
	for _, c := range cases {
		p, err := Parse([]byte(c.folders), []byte(c.policy), home)
		if err == nil {
			t.Errorf("%s: accepted: %+v", c.name, p)
		} else if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not mention %q", c.name, err, c.want)
		}
	}
	if _, err := Parse([]byte(minFolders), []byte(minPolicy), home); err != nil {
		t.Errorf("the minimal files are refused: %v", err)
	}
}

// ownerFiles makes the owner's two files in a stand-in home.
func ownerFiles(t *testing.T, home, folders, policy string) Files {
	t.Helper()
	files := OwnerFiles(home)
	for path, text := range map[string]string{files.Folders: folders, files.Policy: policy} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return files
}

// Each owner file must be one no guarded program can write: not inside
// a folder the folder list opens, and not open to other accounts.
func TestOwnerFileACommandCouldWriteIsRefused(t *testing.T) {
	home := realPath(t.TempDir())
	now := time.Now()
	files := ownerFiles(t, home, minFolders, minPolicy)
	if p, err := Load(files, home, now); err != nil || !strings.Contains(p.Source, files.Policy) || !strings.Contains(p.Source, files.Folders) {
		t.Fatalf("sound files are refused: %v", err)
	}
	for _, opened := range []string{"~/.config", "~/.config/safesh", "~/.config/writ"} {
		ownerFiles(t, home, minFolders+"state: ["+opened+"]\n", minPolicy)
		if _, err := Load(files, home, now); err == nil || !strings.Contains(err.Error(), "could rewrite it") {
			t.Errorf("an owner file inside the opened folder %s: %v", opened, err)
		}
	}
	ownerFiles(t, home, minFolders, minPolicy)
	for _, path := range []string{files.Policy, files.Folders, filepath.Dir(files.Policy), filepath.Dir(files.Folders)} {
		info, _ := os.Stat(path)
		os.Chmod(path, info.Mode().Perm()|0o022)
		if _, err := Load(files, home, now); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
			t.Errorf("%s writable by others: %v", path, err)
		}
		os.Chmod(path, info.Mode().Perm())
	}
	// A file that is there and cannot be read is a fault, not "no file".
	os.Chmod(files.Policy, 0)
	if _, err := Load(files, home, now); err == nil {
		t.Error("an unreadable policy file fell back to the default")
	}
}

// A grant opens one path outside the folder list until a time. It is a
// file in the grants folder, which no command can write; a grant with a
// fault is left out, never read generously.
func TestGrantsOpenOnePathForAWhile(t *testing.T) {
	home := realPath(t.TempDir())
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	files := ownerFiles(t, home, minFolders, minPolicy)
	zshrc, ssh := filepath.Join(home, ".zshrc"), filepath.Join(home, ".ssh")
	load := func() *Policy {
		t.Helper()
		p, err := Load(files, home, now)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := load(); p.CheckWrite(zshrc) == nil {
		t.Fatal("a dotfile is writable with no grant")
	}
	g, err := WriteGrant(files, home, now, zshrc, false, 30*time.Minute, "add a PATH entry", "owner")
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(g.File); info.Mode().Perm() != 0o600 {
		t.Errorf("grant file mode %v", info.Mode())
	}
	p := load()
	if len(p.Grants) != 1 || p.CheckWrite(zshrc) != nil {
		t.Errorf("the grant does not open the file: %+v", p.Grants)
	}
	if p.CheckRemove(zshrc) == nil || p.CheckWrite(filepath.Join(home, ".gitconfig")) == nil || p.CheckWrite(filepath.Join(ssh, "config")) == nil {
		t.Error("a write grant for one file lets it be removed, or opens another")
	}
	if profile := p.Profile(nil); !strings.Contains(profile, `(subpath "`+zshrc+`")`) ||
		!strings.Contains(profile[strings.LastIndex(profile, "(deny file-write-unlink"):], `(subpath "`+zshrc+`")`) {
		t.Errorf("the kernel profile does not carry the grant as write-without-removal:\n%s", profile)
	}
	// It runs out by the clock, with the file still there.
	now = now.Add(31 * time.Minute)
	if p := load(); len(p.Grants) != 0 || p.CheckWrite(zshrc) == nil || len(p.GrantFaults) != 0 {
		t.Errorf("the grant outlived its time: %+v %q", p.Grants, p.GrantFaults)
	}
	// With removal, for a folder.
	if _, err := WriteGrant(files, home, now, ssh, true, time.Hour, "rotate a key", "overseer"); err != nil {
		t.Fatal(err)
	}
	if p := load(); p.CheckWrite(filepath.Join(ssh, "new")) != nil || p.CheckRemove(filepath.Join(ssh, "old")) != nil || p.CheckRemove(ssh) == nil {
		t.Error("a removal grant must open what is inside the folder and never the folder itself")
	}
	// Grants that are never given.
	for name, try := range map[string]func() error{
		"longer than a day": func() error {
			_, err := WriteGrant(files, home, now, zshrc, false, 25*time.Hour, "r", "owner")
			return err
		},
		"the home folder": func() error { _, err := WriteGrant(files, home, now, home, true, time.Hour, "r", "owner"); return err },
		"above home": func() error {
			_, err := WriteGrant(files, home, now, filepath.Dir(home), false, time.Hour, "r", "owner")
			return err
		},
		"the policy folder": func() error {
			_, err := WriteGrant(files, home, now, filepath.Dir(files.Policy), false, time.Hour, "r", "owner")
			return err
		},
		"the folder list": func() error {
			_, err := WriteGrant(files, home, now, files.Folders, false, time.Hour, "r", "owner")
			return err
		},
		"all of .config": func() error {
			_, err := WriteGrant(files, home, now, filepath.Join(home, ".config"), false, time.Hour, "r", "owner")
			return err
		},
		"no reason": func() error { _, err := WriteGrant(files, home, now, zshrc, false, time.Hour, "", "owner"); return err },
		"nobody":    func() error { _, err := WriteGrant(files, home, now, zshrc, false, time.Hour, "r", ""); return err },
	} {
		if err := try(); err == nil {
			t.Errorf("a grant for %s was given", name)
		}
	}
	if entries, _ := os.ReadDir(files.Grants); len(entries) != 2 {
		t.Errorf("a refused grant left a file behind: %d files", len(entries))
	}
	// Grant files written by hand with a fault are left out and listed.
	for name, text := range map[string]string{
		"far.yaml":     "path: " + zshrc + "\nuntil: 2027-06-01T00:00:00Z\nreason: r\ngranted_by: owner\n",
		"unknown.yaml": "path: " + zshrc + "\nuntil: " + now.Add(time.Hour).Format(time.RFC3339) + "\nreason: r\ngranted_by: owner\nforever: true\n",
		"open.yaml":    "path: " + zshrc + "\nuntil: " + now.Add(time.Hour).Format(time.RFC3339) + "\nreason: r\ngranted_by: owner\n",
	} {
		path := filepath.Join(files.Grants, name)
		os.WriteFile(path, []byte(text), 0o600)
		if name == "open.yaml" {
			os.Chmod(path, 0o666)
		}
	}
	p = load()
	if len(p.GrantFaults) != 3 || p.CheckWrite(zshrc) == nil {
		t.Errorf("faulty grants: %q; the dotfile writable: %v", p.GrantFaults, p.CheckWrite(zshrc) == nil)
	}
	if got := p.Check("/nonexistent/safesh", "/usr/bin:/bin").Warnings; len(got) < 3 {
		t.Errorf("--check does not list the ignored grants: %q", got)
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
