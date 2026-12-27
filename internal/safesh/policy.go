// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

// Package safesh is a shell for agents that enforces file safety below
// the command line.
//
// It interprets the command itself (mvdan.cc/sh), so a removal or a
// redirection is judged on the path it really names, after expansion.
// Every external program is started inside a kernel sandbox (seatbelt)
// built from the same policy, so a process any number of levels down is
// held to it too.
//
// PROTOTYPE: not installed anywhere, not reviewed. See docs/safesh.md.
package safesh

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Policy says where a command may write and remove. It comes from the
// owner's files (see Load); nothing in it is taken from the
// environment or the command line, which an agent's command can set.
//
// Every path is absolute with symbolic links resolved, because the
// kernel compares real paths.
type Policy struct {
	// Home is the user's home folder. Nothing may remove it or a folder
	// above it.
	Home string
	// Projects are folders that hold projects (repositories and
	// worktrees). A command may write anywhere inside them, but remove
	// or rename only inside the project it runs in or names.
	Projects []string
	// State holds tool state and caches. Writes and removals are allowed.
	State []string
	// Temp holds temporary folders. Writes and removals are allowed.
	Temp []string
	// Keep holds folders a command may write in, and where nothing may
	// be removed or renamed.
	Keep []string
	// NeverRemove lists paths that may not be removed or renamed, with
	// everything inside them and every folder above them, whatever the
	// other lists say. It grants no write.
	NeverRemove []string
	// Unguarded names programs that start their own sandbox, which the
	// kernel refuses inside another one. They run without the kernel
	// guard; the interpreter's own checks still apply and each start is
	// logged.
	Unguarded []Unguarded
	// Commands are single commands, each in one project, that run
	// without the kernel guard for the same reason.
	Commands []UnguardedCommand
	// PassThrough lists the harness's own commands (hooks, MCP servers),
	// which the system shell runs as they are. See PassThroughFor.
	PassThrough []PassThrough
	// Grants are the time-limited openings in force. Each is already in
	// State or Keep; this is the record of who opened what, for the log
	// and --explain. GrantFaults lists grant files that were left out.
	Grants      []Grant
	GrantFaults []string
	// LogPath is where events are appended.
	LogPath string
	// Source says where the policy came from, for --explain and --check.
	Source string
}

// Unguarded is one program allowed to run outside the kernel guard.
type Unguarded struct {
	// Program is the absolute path of the program file, with symbolic
	// links resolved. A name is not enough: any file can be given a name.
	Program string
	// Args, when set, must be the leading arguments ("build").
	Args []string
	// Reason is logged with every use.
	Reason string
}

// UnguardedCommand is one command, in one project, allowed to run
// outside the kernel guard: a make target that starts its own sandbox.
type UnguardedCommand struct {
	// Project is the project's main checkout. The rule holds there and
	// in its worktrees, and nowhere else.
	Project string
	// Argv is the command, word for word after expansion.
	Argv []string
	// MoreArgs lets further words follow Argv. Without it the command
	// must be exactly Argv.
	MoreArgs bool
	// Reason is logged with every use.
	Reason string
}

// PassThrough is one harness command, compared whole.
type PassThrough struct {
	Command string
	Reason  string
}

// Resolve replaces every folder in the policy by its real path.
func (p *Policy) Resolve() {
	p.Home = realPath(p.Home)
	for _, list := range [][]string{p.Projects, p.State, p.Temp, p.Keep, p.NeverRemove} {
		for i := range list {
			list[i] = realPath(list[i])
		}
	}
	for i := range p.Unguarded {
		p.Unguarded[i].Program = realPath(p.Unguarded[i].Program)
	}
	for i := range p.Commands {
		p.Commands[i].Project = realPath(p.Commands[i].Project)
	}
	if p.LogPath != "" {
		p.LogPath = realPath(p.LogPath)
	}
}

// maxLinks is how many symbolic links one path may pass through, as the
// kernel limits it.
const maxLinks = 40

// unresolvable is where a path that leads nowhere (a loop of symbolic
// links) is judged. No policy opens it, so the operation is refused.
const unresolvable = "/.safesh-unresolvable"

// realPath returns the path the kernel would reach from path: each
// element is taken in turn, a symbolic link is followed where it
// stands (a dangling one too, to the name it would create), and ".."
// goes up from the folder actually reached, not from the text before
// it. The part that does not exist is kept as written.
//
// This is the only way a path is read here. A judgement on any other
// spelling (the cleaned text, or the links that happen to exist) is a
// judgement on some other file.
func realPath(path string) string {
	if !filepath.IsAbs(path) {
		abs, err := filepath.Abs(path)
		if err != nil {
			return unresolvable
		}
		path = abs
	}
	pending := strings.Split(path, "/")
	out, links, missing := "/", 0, false
	for len(pending) > 0 {
		el := pending[0]
		pending = pending[1:]
		switch el {
		case "", ".":
			continue
		case "..":
			out, missing = filepath.Dir(out), false
			continue
		}
		next := filepath.Join(out, el)
		if missing {
			out = next
			continue
		}
		info, err := os.Lstat(next)
		if err != nil {
			out, missing = next, true
			continue
		}
		if info.Mode()&os.ModeSymlink == 0 {
			out = next
			continue
		}
		target, err := os.Readlink(next)
		if links++; err != nil || links > maxLinks {
			return filepath.Join(unresolvable, path)
		}
		if filepath.IsAbs(target) {
			out = "/"
		}
		pending = append(strings.Split(target, "/"), pending...)
	}
	return out
}

// absPath resolves path as a command running in dir would. The two are
// put together as text and resolved as one, so a ".." after a link in
// dir goes where the kernel takes it.
func absPath(dir, path string) string {
	if !filepath.IsAbs(path) {
		path = dir + "/" + path
	}
	return realPath(path)
}

// removalPath is absPath for a removal: the last element is the entry
// being removed, so a symbolic link there is not followed. A trailing
// slash, "." or ".." names the folder the path leads to, and then the
// link is followed, as rm and mv follow it.
func removalPath(dir, path string) string {
	if !filepath.IsAbs(path) {
		path = dir + "/" + path
	}
	entry := strings.TrimRight(path, "/")
	if entry == "" {
		return "/"
	}
	at := strings.LastIndex(entry, "/")
	if base := entry[at+1:]; entry != path || base == "." || base == ".." {
		return realPath(path)
	}
	return filepath.Join(realPath(entry[:at+1]), entry[at+1:])
}

// within reports whether path is root or inside it.
func within(root, path string) bool {
	if root == "/" {
		return true
	}
	return path == root || strings.HasPrefix(path, root+"/")
}

func anyWithin(roots []string, path string) (string, bool) {
	for _, r := range roots {
		if within(r, path) {
			return r, true
		}
	}
	return "", false
}

func (p *Policy) roots() []string {
	out := append([]string{}, p.Projects...)
	out = append(out, p.State...)
	out = append(out, p.Temp...)
	return append(out, p.Keep...)
}

// kept lists the paths where nothing may be removed or renamed.
func (p *Policy) kept() []string {
	return append(append([]string{}, p.Keep...), p.NeverRemove...)
}

// writable reports whether the policy lets a command write path.
func (p *Policy) writable(path string) bool {
	if within("/dev", path) {
		return true
	}
	_, ok := anyWithin(p.roots(), path)
	return ok
}

// ProjectRoot returns the project that holds path: the nearest folder,
// at or above path and inside a projects folder, that has a .git entry.
// A projects folder that is itself a repository (a notes folder, say) is
// a project. It returns "" when there is none.
func (p *Policy) ProjectRoot(path string) string {
	root, ok := anyWithin(p.Projects, path)
	if !ok {
		return ""
	}
	for cur := path; within(root, cur); cur = filepath.Dir(cur) {
		if _, err := os.Lstat(filepath.Join(cur, ".git")); err == nil {
			return cur
		}
		if cur == root {
			break
		}
	}
	return ""
}

// holdsProjects reports whether dir, which is in no project, has a
// project up to two levels down.
func holdsProjects(dir string) bool {
	for _, pat := range []string{"*/.git", "*/*/.git"} {
		if m, _ := filepath.Glob(filepath.Join(dir, pat)); len(m) > 0 {
			return true
		}
	}
	return false
}

// Refusal is a policy decision against an operation. Nothing has run
// when one is returned.
type Refusal struct {
	Op      string // "remove" or "write"
	Path    string // the real path the operation named
	Why     string
	Instead string
}

// Message is what the agent sees. It says what was refused, that
// nothing happened, that a retry will fail the same way, and what to
// do instead.
func (r *Refusal) Message(command string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "safesh: REFUSED, nothing was changed: %s\n", command)
	fmt.Fprintf(&b, "  what:    %s %s\n", r.Op, r.Path)
	fmt.Fprintf(&b, "  why:     %s\n", r.Why)
	fmt.Fprintf(&b, "  instead: %s\n", r.Instead)
	b.WriteString("  This is a fixed rule, not a permission prompt. The same command, sudo, another\n")
	b.WriteString("  spelling or another tool will be refused or blocked the same way. Do not retry.\n")
	b.WriteString("  If the task truly needs this, stop and tell the owner what you need and why.\n")
	return b.String()
}

const emptyVar = "After expansion the command names this path; a variable in it was probably empty or unset. "

// CheckRemove judges removing (or moving away) the entry at path, which
// removalPath has resolved.
func (p *Policy) CheckRemove(path string) *Refusal {
	if r := p.CheckRemoveUnder(path); r != nil {
		return r
	}
	if p.ProjectRoot(path) != path {
		return nil
	}
	if git, err := os.Lstat(filepath.Join(path, ".git")); err == nil && git.IsDir() {
		return &Refusal{Op: "remove", Path: path,
			Why:     "It is a repository's main checkout. Removing it destroys every unpushed commit, branch and stash in it.",
			Instead: "Remove build output inside it, or remove a worktree with `git worktree remove`. Only the owner removes a repository.",
		}
	}
	return nil
}

// CheckRemoveUnder judges removing entries somewhere under path, as
// `find path -delete` does: path must lie within one project or one
// loose folder.
func (p *Policy) CheckRemoveUnder(path string) *Refusal {
	ref := func(why, instead string) *Refusal {
		return &Refusal{Op: "remove", Path: path, Why: why, Instead: instead}
	}
	const name = "Name the exact file or folder inside one project that you mean."
	switch {
	case path == "/":
		return ref(emptyVar+"It is the root of the disk.", name)
	case within(path, p.Home):
		return ref(emptyVar+"It is the home folder, or a folder above it.", name)
	}
	for _, r := range p.roots() {
		if within(path, r) {
			return ref(emptyVar+"It is "+r+", or a folder above it, which holds many projects or all of a tool's state.", name)
		}
	}
	for _, k := range p.kept() {
		if within(k, path) {
			return ref("It is in "+k+", where the owner allows nothing to be removed or renamed.",
				"Leave it. If it is in a folder you may write, write a new file beside it instead of replacing it.")
		}
		if within(path, k) {
			return ref("It holds "+k+", where the owner allows nothing to be removed or renamed.", name)
		}
	}
	if !p.writable(path) {
		return ref("It is outside the folders agents may change (projects, temporary folders, caches).",
			"Work inside a project or a temporary folder. For anything else in the home folder, ask the owner.")
	}
	if _, ok := anyWithin(p.Projects, path); !ok {
		return nil
	}
	if gitHistory(path) {
		return ref("It is a repository's history: its commits, branches, reflog or stash. Removing it by hand cannot be undone.",
			"Use git for this (git branch -D, git stash drop, git worktree remove). A stale lock is removed by its own name (index.lock).")
	}
	if info, err := os.Lstat(path); err != nil || !info.IsDir() {
		return nil
	}
	if p.ProjectRoot(path) == "" && holdsProjects(path) {
		return ref("It is not one project: it holds several repositories.", name)
	}
	return nil
}

// gitHistory reports whether path is a repository's git folder, or the
// part of one that holds what cannot be made again: objects, refs, the
// reflog (which holds the stash), packed-refs, HEAD and config. Lock
// files are not history. Git itself, a program under the kernel guard,
// is not judged here.
func gitHistory(path string) bool {
	if strings.HasSuffix(path, ".lock") {
		return false
	}
	for cur := path; cur != "/" && cur != "."; cur = filepath.Dir(cur) {
		if filepath.Base(cur) != ".git" {
			continue
		}
		if info, err := os.Lstat(cur); err != nil || !info.IsDir() {
			continue
		}
		if cur == path {
			return true
		}
		rel := strings.Split(path[len(cur)+1:], "/")
		switch rel[len(rel)-1] {
		case "packed-refs", "HEAD", "config":
			return true
		}
		return slices.Contains(rel, "objects") || slices.Contains(rel, "refs") || slices.Contains(rel, "logs")
	}
	return false
}

// CheckWrite judges opening path, which absPath has resolved, for
// writing.
func (p *Policy) CheckWrite(path string) *Refusal {
	if p.writable(path) {
		return nil
	}
	return &Refusal{Op: "write", Path: path,
		Why:     "It is outside the folders agents may change (projects, temporary folders, caches).",
		Instead: "Write inside a project or a temporary folder. For a dotfile or anything else in the home folder, ask the owner or the Overseer for a grant: say which path, for how long and why. No command can give itself one.",
	}
}

// wrapper is a program that runs the command that follows it.
type wrapper struct {
	// valued lists its options that take the next word as their value.
	valued string
	// assigns says NAME=value words may come before the command.
	assigns bool
	// chdir is its option that sets the command's working folder.
	chdir string
	// positional counts the words before the command that are not
	// options: timeout's duration.
	positional int
}

// wrappers are the programs the removal check sees through. This is a
// model of what each does with its arguments, and a model can be wrong,
// so it is used only where a miss costs a refusal the kernel guard
// still backs up. Nothing is ever let out of the guard through it: see
// exempt.
var wrappers = map[string]wrapper{
	"sudo": {valued: "-u -g -h -p -C -R -T -U", assigns: true, chdir: "-D"},
	"env":  {valued: "-u -P", assigns: true, chdir: "-C"},
	"nice": {valued: "-n"}, "nohup": {}, "time": {}, "command": {}, "exec": {valued: "-a"},
	"caffeinate": {valued: "-t -w"}, "timeout": {valued: "-s -k", positional: 1}, "gtimeout": {valued: "-s -k", positional: 1},
	"ionice": {valued: "-c -n -p"}, "stdbuf": {valued: "-i -o -e"}, "xcrun": {valued: "--sdk --toolchain"},
	"sandbox-exec": {valued: "-f -n -p -D"}, "arch": {valued: "-arch -e -d"},
}

var assignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// unwrap drops leading wrappers and their options to find the command
// that will really run, and the folder it will run in. A word with "="
// in it is an assignment only where the wrapper takes assignments (env,
// sudo) and only when it is spelled as one. The string of `env -S` is
// split into the words env will make of it.
func unwrap(dir string, args []string) (string, []string) {
	for depth := 0; len(args) > 0 && depth < 16; depth++ {
		name := filepath.Base(args[0])
		w, ok := wrappers[name]
		if !ok {
			break
		}
		args = args[1:]
	options:
		for len(args) > 0 {
			a := args[0]
			opt, value, joined := strings.Cut(a, "=")
			switch {
			case a == "--":
				args = args[1:]
				break options
			case name == "env" && (a == "-S" || a == "--split-string") && len(args) > 1:
				args = append(strings.Fields(args[1]), args[2:]...)
			case name == "env" && strings.HasPrefix(a, "-S") && !strings.HasPrefix(a, "--"):
				args = append(strings.Fields(a[2:]), args[1:]...)
			case name == "env" && opt == "--split-string" && joined:
				args = append(strings.Fields(value), args[1:]...)
			case w.chdir != "" && opt == "--chdir" && joined:
				dir, args = absPath(dir, value), args[1:]
			case w.chdir != "" && (a == w.chdir || a == "--chdir") && len(args) > 1:
				dir, args = absPath(dir, args[1]), args[2:]
			case strings.HasPrefix(a, "-"):
				if strings.Contains(" "+w.valued+" ", " "+a+" ") && len(args) > 1 {
					args = args[1:]
				}
				args = args[1:]
			case w.assigns && assignment.MatchString(a):
				args = args[1:]
			default:
				break options
			}
		}
		for i := 0; i < w.positional && len(args) > 0; i++ {
			args = args[1:]
		}
	}
	return dir, args
}

// removers are the programs whose operands are entries to remove.
var removers = map[string]bool{"rm": true, "rmdir": true, "unlink": true, "shred": true, "trash": true, "mv": true}

// operands returns args without options. Everything after "--" is an
// operand.
func operands(args []string) []string {
	var out []string
	for i, a := range args {
		if a == "--" {
			return append(out, args[i+1:]...)
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			out = append(out, a)
		}
	}
	return out
}

// CheckArgv judges an expanded command line that is about to start in
// dir. It knows the programs agents remove things with; everything else
// is left to the kernel guard.
func (p *Policy) CheckArgv(dir string, args []string) *Refusal {
	dir, args = unwrap(dir, args)
	if len(args) == 0 {
		return nil
	}
	var remove, under []string
	switch filepath.Base(args[0]) {
	case "rm", "rmdir", "unlink", "shred", "trash":
		remove = operands(args[1:])
	case "mv":
		if ops := operands(args[1:]); len(ops) > 1 {
			remove = ops[:len(ops)-1]
			if r := p.CheckWrite(absPath(dir, ops[len(ops)-1])); r != nil {
				return r
			}
		}
	case "find":
		deletes := false
		for i, a := range args {
			if a == "-delete" || ((a == "-exec" || a == "-execdir" || a == "-ok" || a == "-okdir") && i+1 < len(args) && removers[filepath.Base(args[i+1])]) {
				deletes = true
			}
		}
		if deletes {
			// find [-H|-L|-P] [-EXdsx] [-f path] path ... expression
			rest := args[1:]
			for len(rest) > 0 {
				a := rest[0]
				if a == "-f" && len(rest) > 1 {
					under, rest = append(under, rest[1]), rest[2:]
				} else if len(a) > 1 && a[0] == '-' && strings.Trim(a[1:], "HLPEXdsx") == "" {
					rest = rest[1:]
				} else {
					break
				}
			}
			for _, a := range rest {
				if strings.HasPrefix(a, "-") || a == "(" || a == "!" {
					break
				}
				under = append(under, a)
			}
			if len(under) == 0 {
				under = []string{"."}
			}
		}
	}
	for _, target := range remove {
		if target == "" {
			continue // the program itself rejects an empty name
		}
		if r := p.CheckRemove(removalPath(dir, target)); r != nil {
			return r
		}
	}
	for _, start := range under {
		if r := p.CheckRemoveUnder(absPath(dir, start)); r != nil {
			return r
		}
	}
	return nil
}

// RemoveScope lists the folders inside the projects folders where a
// command starting in dir with args may remove and rename: the project
// it runs in and each project its arguments name, with their git
// folders. A program several levels down inherits exactly this.
func (p *Policy) RemoveScope(dir string, args []string) []string {
	var scope []string
	add := func(path string) {
		root := p.ProjectRoot(path)
		if root == "" {
			// A loose file or folder directly named, outside any project.
			if _, ok := anyWithin(p.Projects, path); ok && !holdsProjects(path) && p.CheckRemove(path) == nil {
				root = path
			} else {
				return
			}
		}
		for _, dir := range append([]string{root}, gitDirs(root)...) {
			// A .git file is the project's own text, which any command
			// may write. Whatever it names, the scope stays inside the
			// projects folders: it never opens the rest of the disk.
			// A path the profile cannot spell exactly is left out.
			if _, ok := anyWithin(p.Projects, dir); !ok || !profileSafe(dir) {
				continue
			}
			if _, ok := anyWithin(scope, dir); !ok {
				scope = append(scope, dir)
			}
		}
	}
	if root := p.ProjectRoot(realPath(dir)); root != "" {
		add(root)
	}
	if len(args) > 64 {
		args = args[:64]
	}
	for _, a := range args[min(1, len(args)):] {
		if _, v, ok := strings.Cut(a, "="); ok && strings.HasPrefix(a, "-") {
			a = v
		}
		if a == "" || strings.HasPrefix(a, "-") || len(a) > 1024 {
			continue
		}
		if path := absPath(dir, a); path != realPath(dir) {
			if _, ok := anyWithin(p.Projects, path); ok {
				add(path)
			}
		}
	}
	return scope
}

// gitDirs returns the git folders a worktree at root keeps outside
// itself: a worktree's .git is a file naming a folder in the main
// repository, whose locks and refs every git command renames.
func gitDirs(root string) []string {
	data, err := os.ReadFile(filepath.Join(root, ".git"))
	if err != nil {
		return nil
	}
	dir, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "gitdir: ")
	if !ok {
		return nil
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(root, dir)
	}
	dir = realPath(dir)
	out := []string{dir}
	if common, err := os.ReadFile(filepath.Join(dir, "commondir")); err == nil {
		c := strings.TrimSpace(string(common))
		if !filepath.IsAbs(c) {
			c = filepath.Join(dir, c)
		}
		out = []string{realPath(c)}
	}
	return out
}

// exempt returns why the command args, started in dir, runs outside the
// kernel guard, or "". program is the file that will be started, as an
// absolute path with symbolic links resolved.
//
// This is the one place where words let something out, so nothing in
// it is a model of another program: the listed program must be the
// command's first word (never behind env, nice or any other wrapper),
// the file compared is the file started, and a file in a folder guarded
// programs can write is never exempt, because one of them could have
// put it there.
func (p *Policy) exempt(dir, program string, args []string) string {
	if p.writable(program) || strings.Contains(program, "=") || len(args) == 0 {
		return ""
	}
	for i := range p.Unguarded {
		u := &p.Unguarded[i]
		if u.Program == program && len(args)-1 >= len(u.Args) && slices.Equal(args[1:1+len(u.Args)], u.Args) {
			return u.Reason
		}
	}
	if c := p.unguardedCommand(dir, args); c != nil {
		return c.Reason
	}
	return ""
}

// scrubbed lists the variables an unguarded start never inherits: each
// makes the program, or a shell or toolchain under it, load code or
// choose a tool from a place the command line named. The list is of
// known ones, not a proof; PATH stays, because the listed command needs
// its tools (see the limits in docs/safesh.md).
var scrubbed = []string{
	"BASH_ENV", "ENV", "CDPATH", "GLOBIGNORE", "SHELLOPTS", "BASHOPTS", "PS4", "PROMPT_COMMAND", "IFS",
	"DEVELOPER_DIR", "SDKROOT", "TOOLCHAINS", "XCODE_DEVELOPER_DIR_PATH",
	"MAKEFLAGS", "MFLAGS", "GNUMAKEFLAGS", "MAKEOVERRIDES", "MAKEFILES",
	"PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME", "NODE_OPTIONS", "NODE_PATH",
	"PERL5LIB", "PERL5OPT", "RUBYOPT", "RUBYLIB", "GIT_EXEC_PATH", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
}

var scrubbedPrefixes = []string{"DYLD_", "LD_", "BASH_FUNC_", "GIT_CONFIG_KEY_", "GIT_CONFIG_VALUE_"}

// Scrubbed reports whether the variable called name is withheld from a
// program started outside the guard.
func Scrubbed(name string) bool {
	if slices.Contains(scrubbed, name) || name == "GIT_CONFIG_COUNT" {
		return true
	}
	for _, prefix := range scrubbedPrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// mainCheckout returns the main checkout of the project at root: root
// itself, or for a worktree the repository it belongs to.
//
// A worktree's .git is a file, the project's own text, which any
// command may write. So what it says is believed only when the main
// repository says the same: git records each worktree in
// <main>/.git/worktrees/<name>, and the file gitdir there names the
// worktree's .git. A folder that merely claims to be a worktree of some
// repository is a project of its own.
func mainCheckout(root string) string {
	data, err := os.ReadFile(filepath.Join(root, ".git"))
	if err != nil {
		return root
	}
	dir, ok := strings.CutPrefix(strings.TrimSpace(string(data)), "gitdir: ")
	if !ok {
		return root
	}
	if !filepath.IsAbs(dir) {
		dir = filepath.Join(root, dir)
	}
	dir = realPath(dir)
	common := filepath.Dir(filepath.Dir(dir))
	if filepath.Base(common) != ".git" || filepath.Base(filepath.Dir(dir)) != "worktrees" {
		return root
	}
	if info, err := os.Lstat(common); err != nil || !info.IsDir() {
		return root
	}
	back, err := os.ReadFile(filepath.Join(dir, "gitdir"))
	if err != nil {
		return root
	}
	named := strings.TrimSpace(string(back))
	if !filepath.IsAbs(named) {
		named = filepath.Join(dir, named)
	}
	if realPath(named) != filepath.Join(root, ".git") {
		return root
	}
	return filepath.Dir(common)
}

// unguardedCommand returns the rule that lets args, started in dir, run
// outside the kernel guard, or nil. dir must be in the rule's project
// (its main checkout or one of its worktrees) and args must be the
// rule's words.
func (p *Policy) unguardedCommand(dir string, args []string) *UnguardedCommand {
	if len(p.Commands) == 0 {
		return nil
	}
	root := p.ProjectRoot(realPath(dir))
	if root == "" {
		return nil
	}
	project := mainCheckout(root)
	for i := range p.Commands {
		c := &p.Commands[i]
		if c.Project != project || len(args) < len(c.Argv) || len(args) > len(c.Argv) && !c.MoreArgs {
			continue
		}
		if slices.Equal(args[:len(c.Argv)], c.Argv) {
			return c
		}
	}
	return nil
}

// PassThroughFor returns the rule for a harness command, or nil.
//
// command is everything the harness handed safesh, as one string, and it
// must equal a listed command byte for byte. There is no pattern, no
// trimming and no prefix match, so the only text that can run this way
// is text the owner wrote in the policy file. An agent's command reaches
// safesh inside the harness's wrapper (see wrapperTail), which no listed
// command may look like; and if a harness ever handed an agent's command
// over bare, a match would still mean the agent typed exactly the
// owner's command and nothing else.
func (p *Policy) PassThroughFor(command string) *PassThrough {
	for i := range p.PassThrough {
		if p.PassThrough[i].Command == command {
			return &p.PassThrough[i]
		}
	}
	return nil
}

// wrapperTail matches the end of the wrapper Claude Code puts around an
// agent's command: "… && eval '<command>' < /dev/null && pwd -P >| <file>".
// The policy file may not list a pass-through command that ends this
// way, so no wrapped command can equal a listed one.
var wrapperTail = regexp.MustCompile(`pwd -P >\|? ?\S+\s*$`)

// Wrapped reports whether a command is an agent's, inside the wrapper
// Claude Code puts around one.
func Wrapped(command string) bool { return wrapperTail.MatchString(command) }
