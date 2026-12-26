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

// realPath cleans path and resolves the symbolic links in the part of
// it that exists.
func realPath(path string) string {
	path = filepath.Clean(path)
	rest := ""
	for cur := path; ; {
		if real, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(real, rest)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return path
		}
		rest = filepath.Join(filepath.Base(cur), rest)
		cur = parent
	}
}

// absPath resolves path as a command running in dir would.
func absPath(dir, path string) string {
	if !filepath.IsAbs(path) {
		path = filepath.Join(dir, path)
	}
	return realPath(path)
}

// removalPath is absPath for a removal: the last element is the entry
// being removed, so a symbolic link there is not followed.
func removalPath(dir, path string) string {
	if !filepath.IsAbs(path) {
		path = filepath.Join(dir, path)
	}
	path = filepath.Clean(path)
	if path == "/" {
		return path
	}
	return filepath.Join(realPath(filepath.Dir(path)), filepath.Base(path))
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
// It returns "" when there is none.
func (p *Policy) ProjectRoot(path string) string {
	root, ok := anyWithin(p.Projects, path)
	if !ok {
		return ""
	}
	for cur := path; cur != root && within(root, cur); cur = filepath.Dir(cur) {
		if _, err := os.Lstat(filepath.Join(cur, ".git")); err == nil {
			return cur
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
	if info, err := os.Lstat(path); err != nil || !info.IsDir() {
		return nil
	}
	if p.ProjectRoot(path) == "" && holdsProjects(path) {
		return ref("It is not one project: it holds several repositories.", name)
	}
	return nil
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

// wrappers run the command that follows them. Each lists its options
// that take a value as a separate word.
var wrappers = map[string]string{
	"sudo": "-u -g -h -p -C -D -R -T -U", "env": "-u -C -S -P", "nice": "-n", "nohup": "", "time": "",
	"command": "", "exec": "-a", "caffeinate": "-t -w", "timeout": "-s -k", "gtimeout": "-s -k",
	"ionice": "-c -n -p", "stdbuf": "-i -o -e", "xcrun": "--sdk --toolchain",
	"sandbox-exec": "-f -n -p -D",
}

// unwrap drops leading wrappers, their options and assignments, to find
// the program that will really run.
func unwrap(args []string) []string {
	for len(args) > 0 {
		wrapper := filepath.Base(args[0])
		valued, ok := wrappers[wrapper]
		if !ok {
			break
		}
		args = args[1:]
		for len(args) > 0 && (strings.HasPrefix(args[0], "-") || strings.Contains(args[0], "=")) {
			if strings.Contains(" "+valued+" ", " "+args[0]+" ") && len(args) > 1 {
				args = args[1:]
			}
			args = args[1:]
		}
		if (wrapper == "timeout" || wrapper == "gtimeout") && len(args) > 0 {
			args = args[1:] // the duration
		}
	}
	return args
}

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
	args = unwrap(args)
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
			if a == "-delete" || ((a == "-exec" || a == "-execdir" || a == "-ok") && i+1 < len(args) && filepath.Base(args[i+1]) == "rm") {
				deletes = true
			}
		}
		if deletes {
			for _, a := range args[1:] {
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
			if _, ok := anyWithin(p.Projects, dir); !ok {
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

// unguarded returns the rule that lets the program file at path, which
// is absolute with symbolic links resolved, run outside the kernel
// guard, or nil. The file is compared, not the name it was called by.
func (p *Policy) unguarded(path string, args []string) *Unguarded {
	for i := range p.Unguarded {
		u := &p.Unguarded[i]
		if u.Program != path || len(args) < len(u.Args) {
			continue
		}
		if slices.Equal(args[:len(u.Args)], u.Args) {
			return u
		}
	}
	return nil
}

// mainCheckout returns the main checkout of the project at root: root
// itself, or for a worktree the repository its git folder belongs to.
func mainCheckout(root string) string {
	for _, dir := range gitDirs(root) {
		if filepath.Base(dir) == ".git" {
			return filepath.Dir(dir)
		}
	}
	return root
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
