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
	"strconv"
	"strings"
	"syscall"

	"gopkg.in/yaml.v3"
)

// DefaultPolicyYAML is the policy file safesh uses when the owner has
// none: the values that were built into the prototype.
//
//go:embed default_policy.yaml
var DefaultPolicyYAML []byte

// PolicyFileName is the owner's policy file, under the home folder.
const PolicyFileName = ".config/safesh/policy.yaml"

type policyFile struct {
	Version       int      `yaml:"version"`
	Temp          []string `yaml:"temp"`
	State         []string `yaml:"state"`
	Projects      []string `yaml:"projects"`
	WriteNoRemove []string `yaml:"write_no_remove"`
	NeverRemove   []string `yaml:"never_remove"`
	Programs      []struct {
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

// LoadPolicy reads the policy file at path for the account whose home
// folder is home. A file that does not exist means the built-in default.
// Any other fault is an error, and the caller must then run nothing: a
// policy that cannot be read is not replaced by a weaker one.
func LoadPolicy(path, home string) (*Policy, error) {
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		p, err := ParsePolicy(DefaultPolicyYAML, home)
		if err != nil {
			return nil, fmt.Errorf("built-in default policy: %w", err)
		}
		p.Source = "the built-in default (no " + path + ")"
		return p, nil
	case err != nil:
		return nil, err
	}
	p, err := ParsePolicy(data, home)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	p.Source = path
	// The file an agent could rewrite is no policy. Its folder matters
	// as much as the file: whoever can write the folder can swap it.
	real := realPath(path)
	if p.writable(real) {
		return nil, fmt.Errorf("%s: the policy file is inside a folder it lets commands write; move it out or drop that folder", path)
	}
	for _, check := range []string{real, filepath.Dir(real)} {
		info, err := os.Stat(check)
		if err != nil {
			return nil, err
		}
		if info.Mode().Perm()&0o022 != 0 {
			return nil, fmt.Errorf("%s: writable by group or others (mode %04o); chmod go-w it", check, info.Mode().Perm())
		}
		if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Uid != 0 && int(st.Uid) != os.Getuid() {
			return nil, fmt.Errorf("%s: owned by uid %d, not by this account or root", check, st.Uid)
		}
	}
	return p, nil
}

// ParsePolicy builds a policy from the text of a policy file.
func ParsePolicy(data []byte, home string) (*Policy, error) {
	var f policyFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		return nil, err
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("version is %d; this safesh reads version 1", f.Version)
	}
	home = realPath(home)
	var faults []string
	fault := func(format string, args ...any) { faults = append(faults, fmt.Sprintf(format, args...)) }
	expand := func(key, path string) string {
		switch {
		case path == "~":
			path = home
		case strings.HasPrefix(path, "~/"):
			path = filepath.Join(home, path[2:])
		}
		if !filepath.IsAbs(path) {
			fault("%s: %q is not an absolute path (or one starting with ~/)", key, path)
			return ""
		}
		return realPath(path)
	}
	// A folder commands may write must not be the home folder, hold it,
	// or be the disk root: that would open everything.
	folders := func(key string, in []string, writable bool) []string {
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
			out = append(out, path)
		}
		return out
	}
	p := &Policy{
		Home:        home,
		Temp:        folders("temp", f.Temp, true),
		State:       folders("state", f.State, true),
		Projects:    folders("projects", f.Projects, true),
		Keep:        folders("write_no_remove", f.WriteNoRemove, true),
		NeverRemove: folders("never_remove", f.NeverRemove, false),
	}
	for i, u := range f.Programs {
		key := fmt.Sprintf("unguarded_programs[%d]", i)
		if u.Reason == "" {
			fault("%s: needs a reason", key)
		}
		if strings.HasPrefix(u.Program, "~/") || filepath.IsAbs(u.Program) {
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

// Check lists what an owner should know about the policy in force that
// the loader does not refuse: files the guard trusts that a guarded
// command could rewrite. self is the safesh binary.
func (p *Policy) Check(self string) []string {
	var warn []string
	if self = realPath(self); p.writable(self) {
		warn = append(warn, self+": the safesh binary is in a folder commands may write; install it outside them (for example beside the policy file)")
	}
	for _, u := range p.Unguarded {
		if _, err := os.Stat(u.Program); err != nil {
			warn = append(warn, u.Program+": unguarded program does not exist, so the rule never applies")
		} else if p.writable(u.Program) {
			warn = append(warn, u.Program+": unguarded program is in a folder commands may write, so a command could replace it")
		}
	}
	for _, c := range p.Commands {
		if p.ProjectRoot(c.Project) != c.Project {
			warn = append(warn, c.Project+": unguarded_commands project is not a repository inside a projects folder, so the rule never applies")
		}
	}
	return warn
}
