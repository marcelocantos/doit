// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/marcelocantos/doit/internal/rules"
	"github.com/marcelocantos/doit/internal/shell"
	doitstar "github.com/marcelocantos/doit/internal/starlark"
)

// Level1 evaluates commands against deterministic rules.
//
// Every rule judges the commands sh -c will run, read from the command
// string as the shell reads it (see view.go): each simple command,
// including those after operators, inside substitutions, subshells and
// compound commands, behind wrappers (sudo, env, command, ...) and in
// eval or sh -c strings, with quotes removed. A word the shell expands
// (a variable, a substitution, a glob) cannot be known in advance: deny
// rules treat it as possibly matching, and allow rules never see it.
type Level1 struct {
	rules    []Rule
	allows   []allowRule
	starlark *doitstar.Evaluator
}

// allowRule allows one simple command, given its exact argv.
type allowRule struct {
	ID    string
	Check func(args []string) *Result
}

// Rule is a named, testable deterministic rule.
type Rule struct {
	ID          string
	Description string
	Bypassable  bool                       // true = can be bypassed with --retry
	Check       func(req *Request) *Result // nil = no opinion (pass to next)
}

// NewLevel1 creates a Level1 engine with built-in and config-derived rules.
func NewLevel1(cfgRules map[string]rules.CapRuleConfig) *Level1 {
	return NewLevel1WithStarlark(cfgRules, nil)
}

// NewLevel1WithStarlark creates a Level1 engine with built-in, config-derived,
// and Starlark rules. Starlark rules are evaluated after built-in rules.
func NewLevel1WithStarlark(cfgRules map[string]rules.CapRuleConfig, starlarkEval *doitstar.Evaluator) *Level1 {
	l := &Level1{starlark: starlarkEval}

	// Hardcoded deny rules (never bypassable). A command doit cannot
	// read could be any command, including a permanently blocked one.
	l.rules = append(l.rules, Rule{
		ID:          "deny-unreadable",
		Description: "Block a command doit cannot read the way sh will",
		Check:       checkUnreadable,
	})
	l.rules = append(l.rules, Rule{
		ID:          "deny-rm-catastrophic",
		Description: "Block recursive removal of root, home, or current directory",
		Check:       checkRmCatastrophic,
	})

	// Config deny rules (bypassable with --retry).
	for capName, cfg := range cfgRules {
		l.rules = append(l.rules, compileConfigRules(capName, cfg)...)
	}

	// git checkout . rule (bypassable).
	l.rules = append(l.rules, Rule{
		ID:          "deny-git-checkout-all",
		Description: "Block git checkout . which discards all changes",
		Bypassable:  true,
		Check:       checkGitCheckoutAll,
	})

	// Time-expectation sanity (bypassable): flag obvious mismatches
	// between a declared expected_duration_seconds and a command whose
	// duration we can infer directly (today: sleep N).
	l.rules = append(l.rules, Rule{
		ID:          "flag-duration-mismatch",
		Description: "Flag commands whose duration obviously exceeds the agent's expected_duration_seconds",
		Bypassable:  true,
		Check:       checkDurationMismatch,
	})

	return l
}

// Evaluate runs all rules. First definitive result wins.
// Returns Escalate if no rule has an opinion.
func (l *Level1) Evaluate(req *Request) *Result {
	for _, r := range l.rules {
		if r.Bypassable && req.Retry {
			continue
		}
		if result := r.Check(req); result != nil {
			result.Bypassable = r.Bypassable
			return result
		}
	}

	// Starlark rules see each command the shell may run, by its words
	// after quote removal (an unknown word as written). A deny for any of
	// them denies; an escalate escalates. Allows are collected below.
	var starlarkAllow map[int]*Result
	var starlarkEscalate *Result
	if l.starlark != nil {
		meta := &doitstar.Metadata{
			TimeoutSeconds:          req.TimeoutSeconds,
			ExpectedDurationSeconds: req.ExpectedDurationSeconds,
			Justification:           req.Justification,
			SafetyArg:               req.SafetyArg,
		}
		top := topLevelIndex(req)
		for _, inv := range req.invocations() {
			words := make([]string, len(inv))
			for i, w := range inv {
				words[i] = w.Value
				if !w.Literal {
					words[i] = w.Raw
				}
			}
			starResult, ruleID, starBypassable := l.starlark.EvaluateCommandWithMeta(words[0], words[1:], req.Retry, meta)
			if starResult == nil {
				continue
			}
			res := &Result{
				Decision:   Escalate,
				Level:      1,
				Reason:     starResult.Reason,
				RuleID:     ruleID,
				Bypassable: starBypassable,
			}
			switch starResult.Decision {
			case "deny":
				res.Decision = Deny
				return res
			case "allow":
				if i, ok := top[&inv[0]]; ok {
					if starlarkAllow == nil {
						starlarkAllow = map[int]*Result{}
					}
					if starlarkAllow[i] == nil {
						res.Decision = Allow
						starlarkAllow[i] = res
					}
				}
			default:
				if starlarkEscalate == nil {
					starlarkEscalate = res
				}
			}
		}
	}
	if starlarkEscalate != nil {
		return starlarkEscalate
	}
	if res := l.allowAll(req, starlarkAllow); res != nil {
		return res
	}

	return &Result{
		Decision: Escalate,
		Level:    1,
		Reason:   "no deterministic rule matched",
	}
}

// topLevelIndex maps the first word of each command of a plain script
// to the command's index.
func topLevelIndex(req *Request) map[*shell.Word]int {
	s, err := req.view()
	if err != nil {
		return nil
	}
	m := make(map[*shell.Word]int, len(s.Commands))
	for i, c := range s.Commands {
		if len(c.Words) > 0 {
			m[&c.Words[0]] = i
		}
	}
	return m
}

// allowAll allows the request when every command it runs is allowed by
// an allow rule (or a Starlark allow in starlarkAllow) and doit knows
// everything the shell will do: the string is only simple commands
// joined by ;, &, &&, || and |, with literal words, no assignments and
// no redirections. Returns nil otherwise.
func (l *Level1) allowAll(req *Request, starlarkAllow map[int]*Result) *Result {
	if len(l.allows) == 0 && len(starlarkAllow) == 0 {
		return nil
	}
	s, err := req.view()
	if err != nil || !s.Plain || s.Aliases || len(s.Commands) == 0 {
		return nil
	}
	var first *Result
	for i, c := range s.Commands {
		if len(c.Words) == 0 || len(c.Assigns) > 0 || len(c.Redirects) > 0 || !c.Literal() {
			return nil
		}
		res := starlarkAllow[i]
		if res == nil {
			args := c.Args()
			for _, a := range l.allows {
				if r := a.Check(args); r != nil {
					res = r
					break
				}
			}
		}
		if res == nil {
			return nil
		}
		if first == nil {
			first = res
		}
	}
	return first
}

// Rules returns the list of Go rules for inspection/testing.
func (l *Level1) Rules() []Rule {
	return l.rules
}

// AddProjectContextRules adds allow rules for safeCommands derived from
// project context discovery (🎯T13).
//
// safeCommands is a list of command prefixes (e.g. "go test", "make").
// A command is allowed when its words, after quote removal, start with
// one of them. The allow applies only through allowAll: every command in
// the string must be allowed, and the string may contain nothing doit
// cannot see (expansions, substitutions, redirections, assignments), so
// `make && echo pwned` is not allowed because make is.
func (l *Level1) AddProjectContextRules(projectType string, safeCommands []string) {
	if len(safeCommands) == 0 {
		return
	}
	var prefixes [][]string
	for _, sc := range safeCommands {
		if parts := strings.Fields(sc); len(parts) > 0 {
			prefixes = append(prefixes, parts)
		}
	}
	id := fmt.Sprintf("allow-project-safe-commands-%s", projectType)
	l.allows = append(l.allows, allowRule{
		ID: id,
		Check: func(args []string) *Result {
			for _, p := range prefixes {
				if len(args) >= len(p) && slices.Equal(args[:len(p)], p) {
					return &Result{
						Decision: Allow,
						Level:    1,
						Reason:   fmt.Sprintf("safe command for %s project", projectType),
						RuleID:   id,
					}
				}
			}
			return nil
		},
	})
}

// StarlarkRuleCount returns the number of loaded Starlark rules.
func (l *Level1) StarlarkRuleCount() int {
	if l.starlark == nil {
		return 0
	}
	return l.starlark.RuleCount()
}

// --- Built-in rules ---

// catastrophicPaths is a blacklist of absolute system paths that must never be
// recursively removed. Matching is: the target path equals a blacklisted path
// exactly, OR has that path as a prefix followed by "/". This covers both the
// root of the system dir (rm -rf /usr) and anything underneath it
// (rm -rf /usr/share). /usr2 and /etcd are deliberately NOT caught by this
// rule because they're not children of /usr or /etc.
var catastrophicPaths = []string{
	"/usr", "/etc", "/bin", "/sbin", "/lib", "/lib64",
	"/System", "/Library", "/Users", "/home",
	"/var", "/opt", "/boot", "/dev", "/proc", "/sys",
	// macOS: /var and /etc are /private/var and /private/etc.
	"/private/var", "/private/etc", "/Applications", "/cores",
}

// catastrophicRoots must never be removed themselves, though what is
// below them may be: /private (which holds /private/tmp), /Volumes
// and each mounted volume's root (/Volumes/Data).
var catastrophicRoots = []string{"/private", "/Volumes"}

// isCatastrophicPath reports whether path is or is under a blacklisted
// system path, or is one of the protected roots or a volume root. path
// is clean and absolute; it is compared case-folded (see fold).
func isCatastrophicPath(path string) bool {
	path = fold(path)
	for _, p := range catastrophicPaths {
		p = fold(p)
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	for _, p := range catastrophicRoots {
		if path == fold(p) {
			return true
		}
	}
	if rest, ok := strings.CutPrefix(path, "/volumes/"); ok && rest != "" && !strings.Contains(rest, "/") {
		return true
	}
	return false
}

// workspaceRoots hold directories where people and agents work: below
// one of them (a home directory, the per-user temporary directory) a
// relative removal is ordinary, though the same path written out
// absolutely is still refused by isCatastrophicPath.
var workspaceRoots = []string{"/Users", "/home", "/var/folders", "/private/var/folders"}

// isProtectedResolved reports whether path, the absolute path a relative
// operand resolves to, must not be recursively removed: a protected
// system path, unless it is below a home directory or a per-user
// temporary directory (/Users/a/proj/build is ordinary; /Users/a, /usr/lib
// and /System/Library are not).
func isProtectedResolved(path string) bool {
	if !isCatastrophicPath(path) {
		return false
	}
	f := fold(path)
	for _, root := range workspaceRoots {
		rest, ok := strings.CutPrefix(f, fold(root)+"/")
		if !ok {
			continue
		}
		// rest is <name>/<below>...: below the name is a workspace.
		if _, below, ok := strings.Cut(rest, "/"); ok && below != "" {
			return false
		}
	}
	return true
}

// isOnlyParents reports whether a cleaned relative path is .. repeated
// (.., ../.., ...): always an ancestor of the working directory.
func isOnlyParents(cleaned string) bool {
	for _, c := range strings.Split(cleaned, "/") {
		if c != ".." {
			return false
		}
	}
	return true
}

// workingDirs returns the directory the command runs in, as given and
// with symlinks resolved, or nil when it cannot be known.
func workingDirs(cwd string) []string {
	if cwd == "" {
		wd, err := os.Getwd()
		if err != nil {
			return nil
		}
		cwd = wd
	}
	if !filepath.IsAbs(cwd) {
		abs, err := filepath.Abs(cwd)
		if err != nil {
			return nil
		}
		cwd = abs
	}
	dirs := []string{filepath.Clean(cwd)}
	if real, err := filepath.EvalSymlinks(cwd); err == nil && real != dirs[0] {
		dirs = append(dirs, real)
	}
	return dirs
}

// isAncestorOf reports whether dir is path or one of its ancestors,
// compared case-folded (see fold).
func isAncestorOf(dir, path string) bool {
	dir, path = fold(dir), fold(path)
	return dir == path || dir == "/" || strings.HasPrefix(path, dir+"/")
}

// resolvesToRm reports whether a literal command name that is not
// spelled rm is a symlink to rm that exists now: a path (relative to
// cwd) or a name found on PATH. It cannot see a link created by an
// earlier command in the same line, or a copy or hard link of rm.
func resolvesToRm(name, cwd string) bool {
	path := name
	if !strings.Contains(name, "/") {
		p, err := exec.LookPath(name)
		if err != nil {
			return false
		}
		path = p
	} else if !filepath.IsAbs(path) {
		dirs := workingDirs(cwd)
		if len(dirs) == 0 {
			return false
		}
		path = filepath.Join(dirs[0], path)
	}
	// Every name on the way counts, not only the last: where rm is itself
	// a link to a multicall program (Ubuntu's uutils, BusyBox), the end of
	// the chain no longer says rm. 40 links is the kernel's own limit.
	for range 40 {
		target, err := os.Readlink(path)
		if err != nil {
			break
		}
		if !filepath.IsAbs(target) {
			// The kernel reads it from the folder the link really is in.
			dir, err := filepath.EvalSymlinks(filepath.Dir(path))
			if err != nil {
				break
			}
			target = filepath.Join(dir, target)
		}
		if commandBase(target) == "rm" {
			return true
		}
		path = target
	}
	real, err := filepath.EvalSymlinks(path)
	return err == nil && commandBase(real) == "rm"
}

// isRecursiveLongOption reports whether arg selects GNU rm's recursive
// mode. getopt_long accepts any unambiguous prefix, and no other rm long
// option starts with "r", so "--r", "--rec" and "--recursive" all do.
func isRecursiveLongOption(arg string) bool {
	return len(arg) >= len("--r") && strings.HasPrefix("--recursive", arg)
}

// checkUnreadable denies a command doit cannot read the way sh will.
// What the shell would run is then unknown, so it may be a permanently
// blocked command.
func checkUnreadable(req *Request) *Result {
	if _, err := req.view(); err != nil {
		return &Result{
			Decision: Deny,
			Level:    1,
			Reason:   fmt.Sprintf("doit cannot read this command the way sh will (%v), so it cannot rule out a permanently blocked command; rewrite it, or put it in a script file and have the script approved", err),
			RuleID:   "deny-unreadable",
		}
	}
	return nil
}

// checkRmCatastrophic blocks recursive removal of root, home, current
// directory, blacklisted system paths, globs, and other-user home dirs,
// in every command the shell may run, judged on the words the shell will
// pass. A word whose value is not known until the shell runs (a variable,
// a substitution, a glob) is taken as possibly being the recursive option
// or a protected path.
//
// A relative operand is resolved against every directory a command of
// the request may run in (see rmScope), and command names made to mean
// rm earlier in the request are rm.
func checkRmCatastrophic(req *Request) *Result {
	invs := req.invocations()
	scope := newRmScope(req, invs)
	for _, inv := range invs {
		if r := rmCatastrophic(inv, scope); r != nil {
			return r
		}
	}
	return nil
}

func rmCatastrophic(inv invocation, scope *rmScope) *Result {
	if len(inv) == 0 {
		return nil
	}
	if !couldBeName(inv[0], "rm") && !scope.isRmName(inv[0]) && !scope.resolvesToRm(inv[0].Value) {
		return nil
	}
	deny := func(arg, reason string) *Result {
		return &Result{
			Decision: Deny,
			Level:    1,
			Reason:   fmt.Sprintf("refusing to recursively remove %s %q (permanently blocked)", reason, arg),
			RuleID:   "deny-rm-catastrophic",
		}
	}
	denyUnknown := func(w string) *Result {
		return &Result{
			Decision: Deny,
			Level:    1,
			Reason:   fmt.Sprintf("refusing %q: its value is not known until the shell runs, and it may make this a recursive removal of a protected path (permanently blocked); write the command and paths out literally", w),
			RuleID:   "deny-rm-catastrophic",
		}
	}
	if !inv[0].Literal && inv[0].Split {
		// The name alone may expand to the whole command.
		return denyUnknown(inv[0].Raw)
	}
	args := inv[1:]

	recursive := slices.ContainsFunc(args, func(w shell.Word) bool {
		return w.Literal && (HasAnyFlag([]string{w.Value}, "-r", "-R") || isRecursiveLongOption(w.Value))
	})
	// A literal protected target.
	var target *Result
	for _, w := range args {
		if !w.Literal {
			continue
		}
		if r := rmProtectedLiteral(w, scope, deny); r != nil {
			target = r
			break
		}
	}
	if recursive {
		if target != nil {
			return target
		}
		for _, w := range args {
			if !w.Literal && rmTargetUnknown(w, true) {
				return denyUnknown(w.Raw)
			}
		}
		return nil
	}
	// The recursive option can only come from an unknown word.
	for i, opt := range args {
		if opt.Literal || !couldBeOption(opt) {
			continue
		}
		if target != nil {
			return denyUnknown(opt.Raw)
		}
		for j, w := range args {
			if w.Literal || !rmTargetUnknown(w, false) {
				continue
			}
			// One word supplies both only if it can become several
			// fields that are not all alike.
			if j != i || w.Unbounded || w.Brace {
				return denyUnknown(w.Raw)
			}
		}
	}
	return nil
}

// rmProtectedLiteral returns a denial when the literal word w names a
// protected path.
func rmProtectedLiteral(w shell.Word, scope *rmScope, deny func(arg, reason string) *Result) *Result {
	arg := w.Value
	if arg == "" || arg[0] == '-' {
		return nil
	}
	if strings.Contains(arg, "*") {
		return deny(arg, "glob")
	}
	// Other-user home dirs: ~username or ~username/... Matches any ~
	// followed by a non-/ non-empty character. The current user's
	// home (~, ~/...) is handled below.
	if len(arg) > 1 && arg[0] == '~' && arg[1] != '/' {
		return deny(arg, "other-user home")
	}
	cleaned := filepath.Clean(arg)
	if cleaned == "/" || cleaned == "." || cleaned == ".." {
		return deny(arg, "")
	}
	if isOnlyParents(cleaned) {
		return deny(arg, "ancestor of the working directory")
	}
	if arg == "~" || strings.HasPrefix(arg, "~/") {
		return deny(arg, "")
	}
	if filepath.IsAbs(cleaned) {
		// The working directory or an ancestor of it, by any path.
		for _, dir := range scope.reqDirs {
			if isAncestorOf(cleaned, dir) {
				return deny(arg, "working directory or ancestor")
			}
		}
		// Blacklisted system paths (after cleaning, so /usr/ matches
		// /usr and /usr/share matches /usr).
		if isCatastrophicPath(cleaned) {
			return deny(arg, "system path")
		}
	} else {
		if scope.unknownDir {
			return deny(arg, "path relative to a directory doit cannot know (after a cd)")
		}
		for _, dir := range scope.dirs {
			target := filepath.Join(dir, cleaned)
			for _, wd := range scope.reqDirs {
				if isAncestorOf(target, wd) {
					return deny(arg, "working directory or ancestor")
				}
			}
			if isProtectedResolved(target) {
				return deny(arg, "system path")
			}
		}
	}
	// rm removes the symlink itself when it is the whole operand. A slash
	// after it, or another component, removes the target instead. The
	// target is judged by the same rule as a path written out literally.
	for _, dir := range scope.followDirs(arg) {
		if resolved, ok := followedPath(arg, dir); ok {
			asWord := shell.Word{Value: resolved, Literal: true, Prefix: resolved}
			if r := rmProtectedLiteral(asWord, scope, deny); r != nil {
				return r
			}
		}
	}
	return nil
}

// followedPath reports the path rm removes when arg follows a symlink
// (a trailing slash, or a component after the link). ok is false when
// the operand is the symlink itself or no symlink in the operand is
// followed. Symlinks in the working directory's own prefix (/var on
// macOS) are not part of the operand.
func followedPath(arg, cwd string) (string, bool) {
	if arg == "" || arg[0] == '-' {
		return "", false
	}
	trailing := strings.HasSuffix(arg, "/")
	// Do not Clean first. Clean would turn "link/../etc" into "etc" and
	// hide a symlink named link.
	trimmed := strings.TrimRight(arg, "/")
	var cur string
	var parts []string
	if filepath.IsAbs(trimmed) {
		cur = "/"
		parts = strings.Split(strings.TrimPrefix(trimmed, "/"), "/")
	} else {
		dirs := workingDirs(cwd)
		if len(dirs) == 0 {
			return "", false
		}
		cur = dirs[0]
		parts = strings.Split(trimmed, "/")
	}
	followed := false
	for i, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			parent := filepath.Dir(cur)
			if parent != cur {
				cur = parent
			}
			continue
		}
		next := filepath.Join(cur, p)
		last := i == len(parts)-1
		fi, err := os.Lstat(next)
		if err != nil {
			if !followed {
				return "", false
			}
			return filepath.Clean(filepath.Join(cur, strings.Join(parts[i:], "/"))), true
		}
		if fi.Mode()&os.ModeSymlink != 0 && (!last || trailing) {
			target, err := filepath.EvalSymlinks(next)
			if err != nil {
				return "", false
			}
			followed = true
			if last {
				return target, true
			}
			cur = target
			continue
		}
		cur = next
	}
	if !followed {
		return "", false
	}
	return filepath.Clean(cur), true
}

// rmTargetUnknown reports whether a word whose value is not known could
// be a protected removal target. recursive says the recursive option is
// certainly present: then any glob counts, as it always has (bash
// expands /* to /bin /etc /usr ... after doit has looked). Without it, a
// glob counts only when its matches could be absolute, a home directory,
// or a . or .. entry; matches of a relative pattern such as *.o are names
// below the working directory.
func rmTargetUnknown(w shell.Word, recursive bool) bool {
	if w.Unbounded || w.Tilde || w.Brace {
		return true
	}
	if strings.HasPrefix(w.Prefix, "-") {
		return false // an option, not an operand
	}
	if w.Glob {
		if recursive {
			return true
		}
		v := w.Value
		return strings.HasPrefix(v, "/") || strings.HasPrefix(v, ".") || strings.HasPrefix(v, "[") ||
			strings.Contains(v, "/.") || strings.Contains(v, "/[")
	}
	// One field of unknown text: it could be any path.
	return true
}

// checkGitCheckoutAll blocks the git commands that discard every local
// change: `git checkout .` (or the whole tree by pathspec magic, :/),
// `git checkout -f`, and `git restore` of the whole tree, in every
// command the shell may run, after git's global options. A word that
// could expand to . counts.
func checkGitCheckoutAll(req *Request) *Result {
	wholeTree := func(args []shell.Word) bool {
		for _, w := range args {
			if w.Literal {
				if wholeTreePathspec(w.Value) {
					return true
				}
				continue
			}
			if w.Unbounded || !(w.Tilde || strings.HasPrefix(w.Prefix, "-") || strings.HasPrefix(w.Prefix, "/")) {
				return true
			}
		}
		return false
	}
	for _, inv := range req.invocations() {
		checkout := couldMatchCommand(inv, "git", "checkout", func(args []shell.Word) bool {
			return wholeTree(args) || couldHaveFlag(args, []string{"-f", "--force"})
		})
		restore := couldMatchCommand(inv, "git", "restore", func(args []shell.Word) bool {
			// --staged alone only unstages; the work tree is kept.
			vals := literalValues(args)
			if hasFlag(vals, []string{"-S", "--staged"}) && !hasFlag(vals, []string{"-W", "--worktree"}) && !anySplit(args) {
				return false
			}
			return wholeTree(args)
		})
		if checkout || restore {
			return &Result{
				Decision: Deny,
				Level:    1,
				Reason:   "checkout: refusing to discard all changes (config rule, bypassable)",
				RuleID:   "deny-git-checkout-all",
			}
		}
	}
	return nil
}

// wholeTreePathspec reports whether a git pathspec names the whole
// working tree: . (by any path that cleans to it), or pathspec magic
// (:/, :(top), :!x, ...) unless it is :/<path> below the top.
func wholeTreePathspec(v string) bool {
	if filepath.Clean(v) == "." {
		return true
	}
	if !strings.HasPrefix(v, ":") {
		return false
	}
	if rest, ok := strings.CutPrefix(v, ":/"); ok && rest != "" && filepath.Clean(rest) != "." && !strings.HasPrefix(rest, ":") {
		return false
	}
	return true
}

// durationMismatchFactor is how much larger a detected sleep duration
// must be than the declared expected_duration_seconds before the rule
// fires. A 2× buffer avoids flagging commands that modestly overrun.
const durationMismatchFactor = 2

// checkDurationMismatch inspects the command for a bare `sleep N` at
// the head and, when the agent has supplied expected_duration_seconds,
// flags mismatches where the sleep alone blows through the declared
// budget by more than durationMismatchFactor×.
//
// Scope: only commands whose first two fields are `sleep <number>`.
// Shell composition after that still runs the sleep, so we still flag
// (e.g. `sleep 3600 && echo done` with expected=5 is clearly wrong).
func checkDurationMismatch(req *Request) *Result {
	if req.ExpectedDurationSeconds <= 0 {
		return nil
	}
	// A heuristic, not a safety rule: only a literal sleep is judged.
	sleepSeconds := -1
	for _, inv := range req.invocations() {
		if len(inv) < 2 || !inv[0].Literal || inv[0].Value != "sleep" || !inv[1].Literal {
			continue
		}
		// sleep sums its operands, which may be fractional and carry a
		// unit suffix (s, m, h, d).
		total, ok := 0.0, true
		for _, a := range inv[1:] {
			v, good := parseSleepSeconds(a)
			if !good {
				ok = false
				break
			}
			total += v
		}
		if !ok {
			continue
		}
		n := 1_000_000_000
		if total < float64(n) {
			n = int(math.Ceil(total))
		}
		if n > sleepSeconds {
			sleepSeconds = n
		}
	}
	if sleepSeconds < 0 {
		return nil
	}
	threshold := req.ExpectedDurationSeconds * durationMismatchFactor
	if sleepSeconds <= threshold {
		return nil
	}
	return &Result{
		Decision: Deny,
		Level:    1,
		Reason: fmt.Sprintf(
			"sleep %ds exceeds declared expected_duration_seconds=%d (config rule, bypassable)",
			sleepSeconds, req.ExpectedDurationSeconds,
		),
		RuleID: "flag-duration-mismatch",
	}
}

// parseSleepSeconds reads one literal sleep operand in seconds:
// a non-negative finite number (fractions included) with an
// optional s, m, h or d suffix. ok is false for anything else.
func parseSleepSeconds(w shell.Word) (float64, bool) {
	if !w.Literal || w.Value == "" {
		return 0, false
	}
	v := w.Value
	mult := 1.0
	switch v[len(v)-1] {
	case 's':
		v = v[:len(v)-1]
	case 'm':
		mult, v = 60, v[:len(v)-1]
	case 'h':
		mult, v = 3600, v[:len(v)-1]
	case 'd':
		mult, v = 86400, v[:len(v)-1]
	}
	f, err := strconv.ParseFloat(v, 64)
	// infinity is left alone, as it always was: it is not a duration.
	if err != nil || f < 0 || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	return f * mult, true
}

// --- Config rule compilation ---

func compileConfigRules(capName string, cfg rules.CapRuleConfig) []Rule {
	var result []Rule

	// Each rule judges every command the shell may run; an unknown word
	// that could be one of the flags counts as present.
	flagRule := func(id, sub string, flags []string, reason string) Rule {
		name := capName
		flags = withSynonyms(name, sub, flags)
		forcedPush := name == "git" && sub == "push" && slices.ContainsFunc(flags, func(f string) bool { return f == "--force" || f == "-f" })
		return Rule{
			ID:          id,
			Description: fmt.Sprintf("Reject flags %v for %s", flags, strings.TrimSpace(name+" "+sub)),
			Bypassable:  true,
			Check: func(req *Request) *Result {
				for _, inv := range req.invocations() {
					if couldMatchCommand(inv, name, sub, func(args []shell.Word) bool {
						return couldHaveFlag(args, flags) || (forcedPush && pushIsForced(args))
					}) {
						return &Result{
							Decision: Deny,
							Level:    1,
							Reason:   reason,
							RuleID:   id,
						}
					}
				}
				return nil
			},
		}
	}

	if len(cfg.RejectFlags) > 0 {
		result = append(result, flagRule(
			fmt.Sprintf("deny-%s-flags", capName), "", cfg.RejectFlags,
			fmt.Sprintf("rejected flag for %s (config rule, bypassable)", capName)))
	}

	for subcmd, subRule := range cfg.Subcommands {
		if len(subRule.RejectFlags) > 0 {
			result = append(result, flagRule(
				fmt.Sprintf("deny-%s-%s-flags", capName, subcmd), subcmd, subRule.RejectFlags,
				fmt.Sprintf("%s: rejected flag for %s (config rule, bypassable)", subcmd, capName)))
		}
	}

	return result
}

// withSynonyms adds the other spellings a program accepts for a
// rejected flag: make's --jobs for -j, and for a rejected forced push,
// the push options that overwrite or delete remote refs as well.
func withSynonyms(name, sub string, flags []string) []string {
	out := slices.Clone(flags)
	for _, f := range flags {
		switch {
		case name == "make" && f == "-j":
			out = append(out, "--jobs")
		case name == "git" && sub == "push" && (f == "--force" || f == "-f"):
			out = append(out, "--mirror", "--delete", "-d", "--prune")
		}
	}
	return out
}

// pushIsForced reports whether git push arguments contain a refspec git
// treats as forced (+src:dst) or as a deletion (:dst).
func pushIsForced(args []shell.Word) bool {
	for _, w := range args {
		if w.Literal && len(w.Value) > 1 && (w.Value[0] == '+' || w.Value[0] == ':') {
			return true
		}
		if !w.Literal && (w.Unbounded || w.Prefix == "" || w.Prefix[0] == '+' || w.Prefix[0] == ':') {
			return true
		}
	}
	return false
}

// HasAnyFlag checks whether any element in args matches one of the given flags.
// Handles exact match, combined short flags, short flag with value, and
// long flag with =. Delegates to rules.HasAnyFlag.
func HasAnyFlag(args []string, flags ...string) bool {
	return rules.HasAnyFlag(args, flags...)
}
