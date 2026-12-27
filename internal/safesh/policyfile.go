// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

// DefaultFoldersYAML is the folder list safesh uses when the owner has
// none: where a command may write and remove.
//
//go:embed default_folders.yaml
var DefaultFoldersYAML []byte

// DefaultPolicyYAML is the safesh policy used when the owner has none:
// what runs outside the kernel guard, and the log.
//
//go:embed default_policy.yaml
var DefaultPolicyYAML []byte

// Files names the owner's files. None of them is chosen by a variable or
// a flag at run time: an agent's command can set both.
type Files struct {
	// Folders is the folder list, the one source for every sandbox on
	// the machine. It lives with writ, the profile compiler.
	Folders string
	// Policy is safesh's own policy.
	Policy string
	// Grants is the folder of time-limited openings.
	Grants string
}

// OwnerFiles returns the owner's files under home.
func OwnerFiles(home string) Files {
	return Files{
		Folders: filepath.Join(home, ".config", "writ", "folders.yaml"),
		Policy:  filepath.Join(home, ".config", "safesh", "policy.yaml"),
		Grants:  filepath.Join(home, ".config", "safesh", "grants"),
	}
}

type foldersFile struct {
	Version       int      `yaml:"version"`
	Temp          []string `yaml:"temp"`
	State         []string `yaml:"state"`
	Projects      []string `yaml:"projects"`
	WriteNoRemove []string `yaml:"write_no_remove"`
	NeverRemove   []string `yaml:"never_remove"`
}

type policyFile struct {
	Version  int `yaml:"version"`
	Programs []struct {
		Program string   `yaml:"program"`
		Args    []string `yaml:"args"`
		Reason  string   `yaml:"reason"`
	} `yaml:"unguarded_programs"`
	Commands []struct {
		Project  string   `yaml:"project"`
		Argv     []string `yaml:"argv"`
		MoreArgs bool     `yaml:"more_args"`
		Reason   string   `yaml:"reason"`
	} `yaml:"unguarded_commands"`
	PassThrough []struct {
		Command string `yaml:"command"`
		Reason  string `yaml:"reason"`
	} `yaml:"passthrough"`
	Log string `yaml:"log"`
}

// grantFile is one time-limited opening, written by `safesh --grant`.
type grantFile struct {
	Path      string `yaml:"path"`
	Remove    bool   `yaml:"remove"`
	Until     string `yaml:"until"`
	Reason    string `yaml:"reason"`
	GrantedBy string `yaml:"granted_by"`
}

// Grant is an opening in force: a path outside the folder list that
// commands may write until a time, given by the owner or the Overseer.
type Grant struct {
	Path string
	// Remove lets what is inside Path be removed and renamed too.
	Remove    bool
	Until     time.Time
	Reason    string
	GrantedBy string
	File      string
}

// MaxGrant is the longest a grant may run.
const MaxGrant = 24 * time.Hour

// AccountHome returns the home folder of the user running this process,
// from the user database. $HOME is not asked: a command can set it, and
// a nested shell would then read some other folder's policy file.
func AccountHome() (string, error) {
	u, err := user.LookupId(strconv.Itoa(os.Getuid()))
	if err != nil {
		return "", err
	}
	if !filepath.IsAbs(u.HomeDir) {
		return "", fmt.Errorf("the user database gives no home folder for uid %d", os.Getuid())
	}
	return u.HomeDir, nil
}

// Load reads the owner's files for the account whose home folder is
// home. A file that does not exist means its built-in default. Any other
// fault is an error, and the caller must then run nothing: a policy that
// cannot be read is not replaced by a weaker one.
//
// A grant is the other way round: it only ever widens, so a grant with a
// fault is left out and listed in GrantFaults.
func Load(files Files, home string, now time.Time) (*Policy, error) {
	return load(files, home, now, nil)
}

// load is Load where the files named in had have been there before, so
// that one which is gone is a fault too.
func load(files Files, home string, now time.Time, had map[string]bool) (*Policy, error) {
	var sources []string
	read := func(path string, builtin []byte) ([]byte, error) {
		data, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			if had[path] {
				return nil, fmt.Errorf("%s: it was there and is gone: %w", path, err)
			}
			sources = append(sources, "the built-in default (no "+path+")")
			return builtin, nil
		}
		sources = append(sources, path)
		return data, err
	}
	folders, err := read(files.Folders, DefaultFoldersYAML)
	if err != nil {
		return nil, err
	}
	policy, err := read(files.Policy, DefaultPolicyYAML)
	if err != nil {
		return nil, err
	}
	p, err := Parse(folders, policy, home)
	if err != nil {
		return nil, fmt.Errorf("%s, %s: %w", files.Folders, files.Policy, err)
	}
	p.Source = "folders from " + sources[0] + "; policy from " + sources[1]
	// A file an agent could rewrite is no policy. Its folder matters as
	// much as the file: whoever can write the folder can swap it.
	for _, path := range []string{files.Folders, files.Policy} {
		if err := p.ownerOnly(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	p.loadGrants(files, home, now)
	return p, nil
}

// ownerOnly reports why path is not a file only the owner can change:
// it is inside a folder commands may write, or it or its folder is open
// to other accounts.
func (p *Policy) ownerOnly(path string) error {
	real := realPath(path)
	if p.writable(real) {
		return fmt.Errorf("%s: inside a folder commands may write, so a command could rewrite it; move it out or drop that folder", path)
	}
	for _, check := range []string{real, filepath.Dir(real)} {
		info, err := os.Stat(check)
		if err != nil {
			return err
		}
		if info.Mode().Perm()&0o022 != 0 {
			return fmt.Errorf("%s: writable by group or others (mode %04o); chmod go-w it", check, info.Mode().Perm())
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != 0 && int(st.Uid) != os.Getuid() {
			return fmt.Errorf("%s: owned by uid %d, not by this account or root", check, st.Uid)
		}
	}
	return nil
}

func strict(data []byte, into any) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	return dec.Decode(into)
}

// OwnerPath resolves a path as the owner's files spell it: absolute, or
// under home when it starts with ~/, with symbolic links resolved. It
// returns "" for anything else.
func OwnerPath(home, path string) string { return expandPath(realPath(home), path) }

func expandPath(home, path string) string {
	switch {
	case path == "~":
		path = home
	case strings.HasPrefix(path, "~/"):
		path = filepath.Join(home, path[2:])
	}
	if !filepath.IsAbs(path) {
		return ""
	}
	return realPath(path)
}

// Parse builds a policy from the text of a folder list and a safesh
// policy file.
func Parse(folders, policy []byte, home string) (*Policy, error) {
	var ff foldersFile
	if err := strict(folders, &ff); err != nil {
		return nil, fmt.Errorf("folder list: %w", err)
	}
	var f policyFile
	if err := strict(policy, &f); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	home = realPath(home)
	var faults []string
	fault := func(format string, args ...any) { faults = append(faults, fmt.Sprintf(format, args...)) }
	if ff.Version != 1 {
		fault("folder list: version is %d; this safesh reads version 1", ff.Version)
	}
	if f.Version != 1 {
		fault("policy: version is %d; this safesh reads version 1", f.Version)
	}
	expand := func(key, path string) string {
		real := expandPath(home, path)
		if real == "" {
			fault("%s: %q is not an absolute path (or one starting with ~/)", key, path)
		}
		return real
	}
	// A folder commands may write must not be the home folder, hold it,
	// or be the disk root: that would open everything.
	list := func(key string, in []string, writable bool) []string {
		var out []string
		for _, raw := range in {
			path := expand(key, raw)
			if path == "" {
				continue
			}
			if writable && within(path, home) {
				fault("%s: %q is the home folder or a folder above it", key, raw)
				continue
			}
			if !profileSafe(path) {
				fault("%s: %q has a control character in it, which a kernel profile cannot spell", key, raw)
				continue
			}
			out = append(out, path)
		}
		return out
	}
	p := &Policy{
		Home:        home,
		Temp:        list("temp", ff.Temp, true),
		State:       list("state", ff.State, true),
		Projects:    list("projects", ff.Projects, true),
		Keep:        list("write_no_remove", ff.WriteNoRemove, true),
		NeverRemove: list("never_remove", ff.NeverRemove, false),
	}
	for i, u := range f.Programs {
		key := fmt.Sprintf("unguarded_programs[%d]", i)
		if u.Reason == "" {
			fault("%s: needs a reason", key)
		}
		if strings.Contains(u.Program, "=") {
			fault("%s: program %q has \"=\" in its path, which env would read as an assignment", key, u.Program)
		} else if strings.HasPrefix(u.Program, "~/") || filepath.IsAbs(u.Program) {
			p.Unguarded = append(p.Unguarded, Unguarded{Program: expand(key, u.Program), Args: u.Args, Reason: u.Reason})
		} else {
			fault("%s: program %q must be the program file's absolute path, not a name", key, u.Program)
		}
	}
	for i, c := range f.Commands {
		key := fmt.Sprintf("unguarded_commands[%d]", i)
		if c.Reason == "" {
			fault("%s: needs a reason", key)
		}
		if len(c.Argv) == 0 || c.Argv[0] == "" {
			fault("%s: argv is empty", key)
			continue
		}
		if project := expand(key, c.Project); project != "" {
			p.Commands = append(p.Commands, UnguardedCommand{Project: project, Argv: c.Argv, MoreArgs: c.MoreArgs, Reason: c.Reason})
		}
	}
	for i, c := range f.PassThrough {
		key := fmt.Sprintf("passthrough[%d]", i)
		switch {
		case c.Command == "":
			fault("%s: command is empty", key)
		case wrapperTail.MatchString(c.Command):
			fault("%s: the command ends like the wrapper Claude Code puts around an agent's command, so an agent's command could equal it; list the bare harness command", key)
		default:
			p.PassThrough = append(p.PassThrough, PassThrough{Command: c.Command, Reason: c.Reason})
		}
	}
	if f.Log == "" {
		fault("log: no path")
	} else if p.LogPath = expand("log", f.Log); p.LogPath != "" && p.writable(p.LogPath) {
		fault("log: %q is inside a folder commands may write, so a command could rewrite the log", f.Log)
	}
	if len(faults) > 0 {
		return nil, errors.New(strings.Join(faults, "; "))
	}
	return p, nil
}

// loadGrants adds the grants in force to the policy. A grant that has
// run out is skipped. One with a fault is skipped and listed.
func (p *Policy) loadGrants(files Files, home string, now time.Time) {
	entries, err := os.ReadDir(files.Grants)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			p.GrantFaults = append(p.GrantFaults, files.Grants+": "+err.Error())
		}
		return
	}
	// The owner's own files are never opened by a grant.
	closed := []string{realPath(filepath.Dir(files.Policy)), realPath(filepath.Dir(files.Folders)), realPath(p.LogPath),
		realPath(filepath.Join(filepath.Dir(p.LogPath), lateFolder))}
	var granted []Grant
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		file := filepath.Join(files.Grants, e.Name())
		g, err := p.readGrant(file, home, now, closed)
		switch {
		case err != nil:
			p.GrantFaults = append(p.GrantFaults, file+": "+err.Error())
		case g != nil:
			granted = append(granted, *g)
		}
	}
	// Judged before any grant is applied, so one grant cannot make
	// another's file writable and so acceptable.
	sort.Slice(granted, func(i, j int) bool { return granted[i].Path < granted[j].Path })
	for _, g := range granted {
		p.Grants = append(p.Grants, g)
		if g.Remove {
			p.State = append(p.State, g.Path)
		} else {
			p.Keep = append(p.Keep, g.Path)
		}
	}
}

func (p *Policy) readGrant(file, home string, now time.Time, closed []string) (*Grant, error) {
	if err := p.ownerOnly(file); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var f grantFile
	if err := strict(data, &f); err != nil {
		return nil, err
	}
	until, err := time.Parse(time.RFC3339, f.Until)
	if err != nil {
		return nil, fmt.Errorf("until: %w", err)
	}
	if !until.After(now) {
		return nil, nil // run out
	}
	path := expandPath(realPath(home), f.Path)
	switch {
	case until.Sub(now) > MaxGrant:
		return nil, fmt.Errorf("until %s is more than %s away", f.Until, MaxGrant)
	case path == "":
		return nil, fmt.Errorf("path %q is not an absolute path (or one starting with ~/)", f.Path)
	case within(path, p.Home):
		return nil, fmt.Errorf("path %q is the home folder or a folder above it", f.Path)
	case !profileSafe(path):
		return nil, fmt.Errorf("path %q has a control character in it", f.Path)
	case f.Reason == "" || f.GrantedBy == "":
		return nil, errors.New("needs a reason and granted_by")
	}
	for _, c := range closed {
		if within(path, c) || within(c, path) {
			return nil, fmt.Errorf("path %q is, holds or is inside %s, which no grant opens", f.Path, c)
		}
	}
	return &Grant{Path: path, Remove: f.Remove, Until: until, Reason: f.Reason, GrantedBy: f.GrantedBy, File: file}, nil
}

// PruneGrants deletes the grant files that have run out and returns
// them. A file is deleted only when it reads as a grant and its time
// has passed; one with a fault stays, for --check to list. It is called
// where the owner or the Overseer runs safesh at their own shell
// (--grant, --revoke, --grants, --check), never for a command.
func PruneGrants(files Files, now time.Time) []string {
	entries, err := os.ReadDir(files.Grants)
	if err != nil {
		return nil
	}
	var gone []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".yaml") {
			continue
		}
		file := filepath.Join(files.Grants, e.Name())
		if info, err := os.Lstat(file); err != nil || !info.Mode().IsRegular() {
			continue
		}
		data, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		var f grantFile
		if strict(data, &f) != nil {
			continue
		}
		until, err := time.Parse(time.RFC3339, f.Until)
		if err != nil || until.After(now) {
			continue
		}
		if os.Remove(file) == nil {
			gone = append(gone, file)
		}
	}
	return gone
}

// WriteGrant records a grant in the grants folder and returns it. The
// caller is the owner or the Overseer at their own shell: see the
// command's --grant. The result is checked by loading it back, so a
// grant safesh would ignore is an error here, not a surprise later.
func WriteGrant(files Files, home string, now time.Time, path string, remove bool, d time.Duration, reason, by string) (*Grant, error) {
	if d <= 0 || d > MaxGrant {
		return nil, fmt.Errorf("a grant runs for at most %s", MaxGrant)
	}
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("%q is not an absolute path", path)
	}
	if err := os.MkdirAll(files.Grants, 0o700); err != nil {
		return nil, err
	}
	text, err := yaml.Marshal(grantFile{Path: path, Remove: remove, Until: now.Add(d).Format(time.RFC3339), Reason: reason, GrantedBy: by})
	if err != nil {
		return nil, err
	}
	// A new file of its own every time (created exclusively, mode 0600),
	// so no grant ever overwrites another.
	created, err := os.CreateTemp(files.Grants, now.UTC().Format("20060102T150405Z")+"-*.yaml")
	if err != nil {
		return nil, err
	}
	file := created.Name()
	_, err = created.Write(text)
	if cerr := created.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(file)
		return nil, err
	}
	p, err := Load(files, home, now)
	if err == nil {
		for i := range p.Grants {
			if p.Grants[i].File == file {
				return &p.Grants[i], nil
			}
		}
		err = errors.New(strings.Join(p.GrantFaults, "; "))
	}
	os.Remove(file) // the one file this call made
	return nil, fmt.Errorf("the grant would not take effect: %w", err)
}

// PassThroughPath is the PATH a pass-through command gets. It is fixed,
// and holds only folders no guarded program can write, so the words of
// the owner's command are found where the owner would expect and
// nowhere a command could have put a stand-in.
const PassThroughPath = "/usr/bin:/bin:/usr/sbin:/sbin"

// PassThroughEnv returns env as a pass-through command gets it: with
// the fixed PATH and without the variables that make a shell or an
// interpreter load code (see Scrubbed).
func PassThroughEnv(env []string) []string {
	out := []string{"PATH=" + PassThroughPath}
	for _, kv := range env {
		if name, _, _ := strings.Cut(kv, "="); name != "PATH" && !Scrubbed(name) {
			out = append(out, kv)
		}
	}
	return out
}

// RealPath returns the path the kernel would reach from path.
func RealPath(path string) string { return realPath(path) }

// lookUp finds the program a command word names, in the folders of
// pathList, as an absolute path with symbolic links resolved.
func lookUp(word, dir, pathList string) string {
	if strings.Contains(word, "/") {
		return absPath(dir, word)
	}
	for _, folder := range filepath.SplitList(pathList) {
		candidate := filepath.Join(folder, word)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return realPath(candidate)
		}
	}
	return ""
}

// Report is what `safesh --check` says about a policy that loaded.
type Report struct {
	// Warnings are faults the loader does not refuse: a file the guard
	// trusts that a guarded command could rewrite, a rule that can never
	// apply, a grant left out.
	Warnings []string
	// Notes are facts the owner should have in view, and nothing to fix.
	Notes []string
}

// Check examines the policy in force. self is the safesh binary and
// pathList the PATH commands are found on (the owner's, at the check).
//
// The rule behind every warning: what runs outside the guard, and what
// decides that, must be a file no guarded program can write.
func (p *Policy) Check(self, pathList string) Report {
	var r Report
	warn := func(format string, args ...any) { r.Warnings = append(r.Warnings, fmt.Sprintf(format, args...)) }
	note := func(format string, args ...any) { r.Notes = append(r.Notes, fmt.Sprintf(format, args...)) }
	if strings.Contains(p.Source, "the built-in default") {
		note("%s", p.Source)
	}
	if self = realPath(self); p.writable(self) {
		warn("%s: the safesh binary is in a folder commands may write; install it outside them (for example beside the policy file)", self)
	}
	for _, u := range p.Unguarded {
		if _, err := os.Stat(u.Program); err != nil {
			warn("%s: unguarded program does not exist, so the rule never applies", u.Program)
		} else if p.writable(u.Program) {
			warn("%s: unguarded program is in a folder commands may write, so a command could replace it; it stays guarded and the rule never applies", u.Program)
		} else {
			note("%s %s runs outside the guard with the whole account's write access, and so does all it starts", u.Program, strings.Join(u.Args, " "))
		}
	}
	for _, c := range p.Commands {
		words := strings.Join(c.Argv, " ")
		if p.ProjectRoot(c.Project) != c.Project {
			warn("%s: unguarded_commands project is not a repository inside a projects folder, so the rule for %q never applies", c.Project, words)
		}
		switch program := lookUp(c.Argv[0], c.Project, pathList); {
		case program == "":
			warn("%q in %s: %s is not on PATH here, so the rule may never apply", words, c.Project, c.Argv[0])
		case p.writable(program):
			warn("%q in %s: %s is %s, in a folder commands may write, so a command could replace it; it stays guarded and the rule never applies", words, c.Project, c.Argv[0], program)
		default:
			note("%q in %s runs outside the guard: it trusts that project's own files (its Makefile), every program on PATH and the environment", words, c.Project)
		}
		if c.MoreArgs {
			note("%q in %s takes any further words (more_args), unguarded too", words, c.Project)
		}
	}
	for _, c := range p.PassThrough {
		words := strings.Fields(c.Command)
		if len(words) == 0 {
			continue
		}
		if program := lookUp(words[0], "/", PassThroughPath); program == "" {
			warn("pass-through %q: %s is not in %s, the PATH a pass-through command gets; give its absolute path", c.Command, words[0], PassThroughPath)
		} else if !present(program) {
			warn("pass-through %q: %s does not exist", c.Command, program)
		} else if p.writable(program) {
			warn("pass-through %q: %s is in a folder commands may write, so a command could replace what runs unguarded", c.Command, program)
		}
		for _, word := range words[1:] {
			word = strings.Trim(word, `"'`)
			path := expandPath(p.Home, word)
			if path == "" {
				continue
			}
			if _, err := os.Lstat(path); err == nil && p.writable(path) {
				warn("pass-through %q: %s is in a folder commands may write, so a command could rewrite what runs unguarded", c.Command, path)
			}
		}
		note("pass-through %q runs under /bin/bash outside the guard", c.Command)
	}
	for _, folder := range p.Projects {
		if _, err := os.Lstat(filepath.Join(folder, ".git")); err == nil {
			note("%s: this projects folder is itself a repository, so a command run anywhere in it (outside a repository of its own) may remove anything in it", folder)
		}
	}
	for _, f := range p.GrantFaults {
		warn("grant ignored: %s", f)
	}
	return r
}
