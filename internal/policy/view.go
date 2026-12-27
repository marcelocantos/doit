// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"path/filepath"
	"strings"

	"github.com/marcelocantos/doit/internal/rules"
	"github.com/marcelocantos/doit/internal/shell"
)

// Rules judge what sh -c will run, not the text as written. The view of
// a request is its parsed form: every simple command the shell can run,
// with each word either the exact field the shell passes or marked as
// unknown until the shell runs (an expansion, a glob). Rules that deny
// must treat an unknown word as possibly matching; rules that allow must
// see only exact words.

// invocation is the words of one command the shell may run.
type invocation []shell.Word

// wildcard stands for a command about which nothing is known: any name,
// any arguments.
var wildcard = invocation{{Raw: "<unknown>", Split: true, Unbounded: true}}

// maxNestedParse bounds how deeply eval and sh -c strings are re-read.
// Anything deeper is treated as unknown.
const maxNestedParse = 4

// wrappers run their arguments as a command. Every suffix of their
// arguments is treated as a command the shell may run.
var wrappers = map[string]bool{
	"command": true, "exec": true, "nohup": true, "nice": true, "time": true,
	// Multicall programs: the word after them names what they run.
	"busybox": true, "toybox": true, "coreutils": true,
	"sudo": true, "doas": true, "env": true, "timeout": true, "stdbuf": true,
	"setsid": true, "caffeinate": true, "ionice": true, "chrt": true,
	"taskset": true, "builtin": true,
}

// shells run their -c argument as a command string.
var shells = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true,
}

// view returns the request's parsed command, parsing it once.
func (req *Request) view() (*shell.Script, error) {
	if !req.parsed || req.parsedFor != req.Command {
		req.script, req.parseErr = shell.Parse(req.Command)
		req.parsed, req.parsedFor = true, req.Command
	}
	return req.script, req.parseErr
}

// invocations lists every command the request may run, including those
// behind wrappers (sudo rm ...), eval and sh -c. A command that cannot
// be read is the wildcard.
func (req *Request) invocations() []invocation {
	s, err := req.view()
	if err != nil {
		return []invocation{wildcard}
	}
	return scriptInvocations(s, 0)
}

func scriptInvocations(s *shell.Script, depth int) []invocation {
	var out []invocation
	if s.Aliases {
		// An alias defined on one line changes what a later command name
		// means.
		out = append(out, wildcard)
	}
	for _, c := range s.Commands {
		if setsCodeVariable(c) {
			out = append(out, wildcard)
		}
		if len(c.Words) > 0 {
			addInvocation(c.Words, depth, &out)
		}
	}
	return out
}

// declarations assign the variables named in their NAME=value words.
var declarations = map[string]bool{
	"export": true, "declare": true, "typeset": true, "readonly": true, "local": true,
}

// readers assign a variable named by an operand from input (printf
// only with -v).
var readers = map[string]bool{
	"read": true, "printf": true, "getopts": true, "mapfile": true, "readarray": true,
}

// setsCodeVariable reports whether c sets a variable whose value a later
// shell runs as code: PS4, expanded (with command substitution) before
// each command under set -x, and BASH_ENV, the file a non-interactive
// bash sources at start. PS4 with no command substitution in it is
// harmless, and BASH_ENV naming a file is read like `sh FILE`. (PS1,
// PS2, PROMPT_COMMAND and ENV are read only by interactive shells.)
func setsCodeVariable(c *shell.Command) bool {
	dangerous := func(w shell.Word) bool {
		name, val, ok := strings.Cut(w.Value, "=")
		if !ok {
			return false
		}
		switch name {
		case "BASH_ENV":
			// A file is like a script operand (sh FILE); standard input or
			// a process substitution is text doit cannot read.
			return strings.HasPrefix(val, "/dev/") || strings.HasPrefix(val, "/proc/") || strings.HasPrefix(val, "<(")
		case "PS4":
			// Command substitution, or ${x@P}, which expands another
			// variable as a prompt.
			return strings.Contains(val, "$(") || strings.Contains(val, "`") || strings.Contains(val, "@P")
		}
		return false
	}
	for _, a := range c.Assigns {
		if dangerous(a) {
			return true
		}
	}
	if len(c.Words) == 0 || !c.Words[0].Literal {
		return false
	}
	base := commandBase(c.Words[0].Value)
	for i, w := range c.Words[1:] {
		if declarations[base] && dangerous(w) {
			return true
		}
		if base == "printf" && (i == 0 || c.Words[i].Value != "-v") {
			continue
		}
		// A variable name that is itself an expansion is not followed.
		if readers[base] && w.Literal && (w.Value == "PS4" || w.Value == "BASH_ENV") {
			return true
		}
	}
	return false
}

// nameAliases are other names for programs the rules model: GNU's
// g-prefixed names, as Homebrew installs findutils and coreutils (grm is
// rm, and a g-prefixed wrapper is the wrapper), and its gnu-prefixed ones.
var nameAliases = map[string]string{
	"gfind": "find", "gxargs": "xargs", "grm": "rm",
	"genv": "env", "gnice": "nice", "gnohup": "nohup", "gtimeout": "timeout", "gstdbuf": "stdbuf",
	// GNU's programs where uutils has taken the plain names (Ubuntu).
	"gnurm": "rm", "gnuenv": "env", "gnunice": "nice", "gnunohup": "nohup", "gnutimeout": "timeout", "gnustdbuf": "stdbuf",
}

// commandBase is the program a literal command name runs, for matching:
// its base name, case-folded (this Mac's volumes are case-insensitive,
// so RM and /BIN/RM run rm), with GNU's g-prefixed names read as theirs.
// Folding on a case-sensitive volume only makes deny rules see more.
func commandBase(name string) string {
	b := fold(filepath.Base(name))
	if a, ok := nameAliases[b]; ok {
		return a
	}
	return b
}

func addInvocation(ws []shell.Word, depth int, out *[]invocation) {
	*out = append(*out, ws)
	addExpansions(ws, depth, out, true)
}

// addExpansions adds the commands ws makes another program run: behind
// a wrapper, through xargs or find, as a git alias, in an eval, trap or
// sh -c string, or from a shell's standard input. suffixes is false for
// a command that is itself a suffix of a wrapper's arguments: the outer
// wrapper already lists every suffix, so they are not listed again.
func addExpansions(ws []shell.Word, depth int, out *[]invocation, suffixes bool) {
	if !ws[0].Literal {
		return
	}
	base := commandBase(ws[0].Value)
	switch base {
	case "xargs", "find", "git":
		if depth >= maxNestedParse {
			*out = append(*out, wildcard)
			return
		}
	}
	switch base {
	case "xargs":
		// xargs runs the command after its options with more operands
		// read from input: any suffix may be that command, and the
		// operands are unknown words.
		for i := 1; i < len(ws); i++ {
			cmd := append(append([]shell.Word{}, ws[i:]...), unknownOperands)
			addInvocation(cmd, depth+1, out)
		}
		return
	case "find":
		addFindInvocations(ws, depth, out)
		return
	case "git":
		addGitInvocations(ws, depth, out)
	}
	if wrappers[base] {
		if base == "env" && envSplitsString(ws[1:]) {
			// env -S splits its argument into a command line by rules of
			// its own.
			*out = append(*out, wildcard)
		}
		if base == "sudo" && sudoShellReadsStdin(ws[1:]) {
			// sudo -s or -i with no command starts a shell that reads
			// its commands from standard input.
			*out = append(*out, wildcard)
		}
		if !suffixes {
			return
		}
		for i := 1; i < len(ws); i++ {
			*out = append(*out, ws[i:])
			addExpansions(ws[i:], depth, out, false)
		}
		return
	}
	addNested(ws, depth, out)
}

// sudoShellReadsStdin reports whether sudo's arguments ask for a shell
// (-s, --shell, -i, --login) and name no command, so the shell reads
// its commands from standard input. With a command, sudo passes its
// words to the shell quoted, and they are judged as a suffix like any
// wrapped command.
func sudoShellReadsStdin(args []shell.Word) bool {
	asksForShell := false
	for i := 0; i < len(args); i++ {
		w := args[i]
		if !w.Literal {
			return false // an unknown word: most likely the command
		}
		v := w.Value
		if v == "--" {
			return asksForShell && i+1 == len(args)
		}
		if !strings.HasPrefix(v, "-") {
			if name, _, ok := strings.Cut(v, "="); ok && name != "" && !strings.Contains(name, "/") {
				continue // VAR=value before the command
			}
			return false // the command
		}
		if strings.HasPrefix(v, "--") {
			name, _, attached := strings.Cut(v, "=")
			switch {
			case name == "--shell" || name == "--login":
				asksForShell = true
			case !attached && sudoLongWithArg[name]:
				i++
			case !attached && len(name) >= len("--c") && strings.HasPrefix("--chdir", name):
				i++
			}
			continue
		}
		for j := 1; j < len(v); j++ {
			if v[j] == 's' || v[j] == 'i' {
				asksForShell = true
			}
			if v[j] == 'D' || strings.IndexByte(sudoShortWithArg, v[j]) >= 0 {
				if j == len(v)-1 {
					i++ // its argument is the next word
				}
				break
			}
		}
	}
	return asksForShell
}

// envSplitsString reports whether env's arguments include -S or
// --split-string (alone, attached, or in a cluster of short options)
// before the command. An unknown word that could be an option counts.
func envSplitsString(args []shell.Word) bool {
	for i := 0; i < len(args); i++ {
		w := args[i]
		if !w.Literal {
			return couldBeOption(w)
		}
		v := w.Value
		if v == "--" || !strings.HasPrefix(v, "-") || v == "-" {
			return false // the assignments and the command follow
		}
		if strings.HasPrefix(v, "--") {
			name, _, hasArg := strings.Cut(v, "=")
			if len(name) >= len("--s") && strings.HasPrefix("--split-string", name) {
				return true
			}
			if !hasArg && (strings.HasPrefix("--unset", name) || strings.HasPrefix("--chdir", name)) && len(name) > len("--") {
				i++ // the option's argument
			}
			continue
		}
		for j, r := range v[1:] {
			if r == 'S' {
				return true
			}
			if r == 'u' || r == 'C' || r == 'P' {
				if j == len(v)-2 {
					i++ // the option's argument is the next word
				}
				break // or the rest of this one
			}
		}
	}
	return false
}

// unknownOperands stands for operands a program reads from its input:
// any number of words of any text.
var unknownOperands = shell.Word{Raw: "<input>", Split: true, Unbounded: true}

// findOperand stands for the paths find substitutes for {}: unknown
// paths that all start with prefix (find's starting point), one per
// command for -exec ... ; and several for -exec ... +.
func findOperand(prefix string, several bool) shell.Word {
	w := shell.Word{Raw: "{}", Prefix: prefix, Value: prefix + "*"}
	if several {
		w.Split, w.Glob = true, true
	}
	return w
}

// addFindInvocations adds the commands find runs (-exec, -execdir, -ok,
// -okdir) with {} as unknown paths below its starting points, and for
// -delete a recursive removal of each starting point.
func addFindInvocations(ws []shell.Word, depth int, out *[]invocation) {
	i := 1
	// Leading options: -H -L -P, -D debugopts, -Olevel.
	for i < len(ws) && ws[i].Literal {
		v := ws[i].Value
		if v == "-H" || v == "-L" || v == "-P" || strings.HasPrefix(v, "-O") {
			i++
			continue
		}
		if v == "-D" {
			i += 2
			continue
		}
		break
	}
	var starts []shell.Word
	for ; i < len(ws); i++ {
		w := ws[i]
		if w.Literal && (strings.HasPrefix(w.Value, "-") || w.Value == "(" || w.Value == "!") {
			break
		}
		starts = append(starts, w)
	}
	if len(starts) == 0 {
		starts = []shell.Word{{Raw: ".", Value: ".", Literal: true, Prefix: "."}}
	}
	// Every path find reports starts with one of the starting points.
	prefix := ""
	for j, w := range starts {
		p := w.Prefix
		if !w.Literal {
			prefix = ""
			break
		}
		if j == 0 {
			prefix = p
			continue
		}
		for !strings.HasPrefix(p, prefix) {
			prefix = prefix[:len(prefix)-1]
		}
	}
	for ; i < len(ws); i++ {
		w := ws[i]
		if !w.Literal {
			continue
		}
		switch w.Value {
		case "-delete":
			rm := []shell.Word{
				{Raw: "rm", Value: "rm", Literal: true, Prefix: "rm"},
				{Raw: "-r", Value: "-r", Literal: true, Prefix: "-r"},
			}
			addInvocation(append(rm, starts...), depth+1, out)
		case "-exec", "-execdir", "-ok", "-okdir":
			p := prefix
			if w.Value == "-execdir" || w.Value == "-okdir" {
				p = "./"
			}
			var cmd []shell.Word
			j := i + 1
			several := false
			for ; j < len(ws); j++ {
				a := ws[j]
				if a.Literal && a.Value == ";" {
					break
				}
				if a.Literal && a.Value == "+" && j > i+1 && ws[j-1].Literal && ws[j-1].Value == "{}" {
					several = true
					break
				}
				cmd = append(cmd, a)
			}
			for k, a := range cmd {
				if a.Literal && strings.Contains(a.Value, "{}") {
					cmd[k] = findOperand(p, several)
				}
			}
			if len(cmd) > 0 {
				addInvocation(cmd, depth+1, out)
			}
			i = j
		}
	}
}

// gitOptionsWithArg are git's global options that take the next word.
var gitOptionsWithArg = map[string]bool{
	"-C": true, "-c": true, "--git-dir": true, "--work-tree": true,
	"--namespace": true, "--super-prefix": true, "--config-env": true,
}

// addGitInvocations adds `git <subcommand> ...` with git's global
// options removed, so rules find the subcommand where git does, and the
// expansion of an alias defined on the command line with -c.
func addGitInvocations(ws []shell.Word, depth int, out *[]invocation) {
	aliases := map[string]string{}
	i := 1
	for i < len(ws) {
		w := ws[i]
		if !w.Literal {
			// An unknown word among the options: the subcommand may be
			// anywhere after it; the rules treat it as possibly any word.
			break
		}
		if !strings.HasPrefix(w.Value, "-") {
			break
		}
		if gitOptionsWithArg[w.Value] {
			if w.Value == "-c" && i+1 < len(ws) {
				v := ws[i+1]
				if !v.Literal {
					// Could define any alias, including one that runs a
					// shell command.
					*out = append(*out, wildcard)
				} else if name, val, ok := strings.Cut(v.Value, "="); ok && strings.HasPrefix(strings.ToLower(name), "alias.") {
					aliases[name[len("alias."):]] = val
				}
			}
			i += 2
			continue
		}
		i++
	}
	if i >= len(ws) {
		return
	}
	norm := append([]shell.Word{ws[0]}, ws[i:]...)
	if i > 1 {
		*out = append(*out, norm)
	}
	sub := ws[i]
	if !sub.Literal {
		return
	}
	val, ok := aliases[sub.Value]
	if !ok {
		return
	}
	if strings.HasPrefix(val, "!") {
		// A shell alias: git runs the text after ! with sh, followed by
		// the remaining arguments.
		code := val[1:]
		for _, a := range ws[i+1:] {
			if !a.Literal {
				*out = append(*out, wildcard)
				return
			}
			code += " '" + strings.ReplaceAll(a.Value, "'", `'\''`) + "'"
		}
		s, err := shell.Parse(code)
		if err != nil {
			*out = append(*out, wildcard)
			return
		}
		*out = append(*out, scriptInvocations(s, depth+1)...)
		return
	}
	s, err := shell.Parse(val)
	if err != nil || s.Single() == nil {
		*out = append(*out, wildcard)
		return
	}
	expanded := append([]shell.Word{ws[0]}, s.Single().Words...)
	expanded = append(expanded, ws[i+1:]...)
	addGitInvocations(expanded, depth+1, out)
	*out = append(*out, expanded)
}

// addNested adds the commands inside an eval or sh -c string.
func addNested(ws []shell.Word, depth int, out *[]invocation) {
	if len(ws) == 0 || !ws[0].Literal {
		return
	}
	var code shell.Word
	switch base := commandBase(ws[0].Value); {
	case base == "eval":
		if len(ws) == 1 {
			return
		}
		var parts []string
		for _, w := range ws[1:] {
			if !w.Literal {
				*out = append(*out, wildcard)
				return
			}
			parts = append(parts, w.Value)
		}
		code = shell.Word{Literal: true, Value: strings.Join(parts, " ")}
	case base == "trap":
		// trap ACTION CONDITION...: the shell runs ACTION later, as eval
		// would. -l and -p only print.
		args := ws[1:]
		for len(args) > 0 && args[0].Literal && (args[0].Value == "-l" || args[0].Value == "-p") {
			args = args[1:]
		}
		if len(args) > 0 && args[0].Literal && args[0].Value == "--" {
			args = args[1:]
		}
		if len(args) == 0 {
			return
		}
		code = args[0]
	case base == "." || base == "source":
		// The file is read now; only standard input and a process
		// substitution are text doit could not see.
		args := ws[1:]
		if len(args) > 0 && args[0].Literal && args[0].Value == "--" {
			args = args[1:]
		}
		if len(args) > 0 && readsStdinOrPipe(args[0]) {
			*out = append(*out, wildcard)
		}
		return
	case shells[base]:
		var ok bool
		code, ok = shellCommandString(ws[1:])
		if !ok {
			if shellReadsStdin(ws[1:]) {
				// The commands come from standard input: a pipe, a
				// here-document or a here-string doit does not read.
				*out = append(*out, wildcard)
			}
			return
		}
	default:
		return
	}
	if !code.Literal || depth >= maxNestedParse {
		*out = append(*out, wildcard)
		return
	}
	s, err := shell.Parse(code.Value)
	if err != nil {
		*out = append(*out, wildcard)
		return
	}
	*out = append(*out, scriptInvocations(s, depth+1)...)
}

// readsStdinOrPipe reports whether a file operand is standard input, a
// descriptor, or a process substitution: text that is not a file doit
// could have looked at.
func readsStdinOrPipe(w shell.Word) bool {
	if !w.Literal {
		return strings.HasPrefix(w.Raw, "<(") || strings.HasPrefix(w.Prefix, "/dev/") || strings.HasPrefix(w.Prefix, "/proc/")
	}
	v := filepath.Clean(w.Value)
	return v == "/dev/stdin" || strings.HasPrefix(v, "/dev/fd/") || v == "/dev/tty" ||
		(strings.HasPrefix(v, "/proc/") && strings.Contains(v, "/fd/"))
}

// shellLongOptionsWithArg are bash's long options that take the next word.
var shellLongOptionsWithArg = map[string]bool{"--rcfile": true, "--init-file": true}

// shellReadsStdin reports whether a shell started with args (and no -c)
// reads its commands from standard input: no script operand, -s or -i,
// a script that is standard input, or an option doit cannot read.
func shellReadsStdin(args []shell.Word) bool {
	stdin := false
	for i := 0; i < len(args); i++ {
		w := args[i]
		if !w.Literal {
			if couldBeOption(w) || readsStdinOrPipe(w) {
				return true
			}
			return stdin // a script operand doit cannot name
		}
		v := w.Value
		if v == "--" || v == "-" {
			if i+1 < len(args) {
				return stdin || readsStdinOrPipe(args[i+1])
			}
			return true
		}
		if strings.HasPrefix(v, "--") {
			if shellLongOptionsWithArg[v] {
				i++
			}
			continue
		}
		if len(v) > 1 && (v[0] == '-' || v[0] == '+') {
			for _, r := range v[1:] {
				switch r {
				case 's', 'i':
					if v[0] == '-' {
						stdin = true
					}
				case 'o', 'O':
					i++ // the option's argument
				}
			}
			continue
		}
		return stdin || readsStdinOrPipe(w) // the script operand
	}
	return true
}

// shellCommandString finds the command string of sh [options] -c STRING.
// ok is false when the invocation has no -c (it reads a file or stdin).
// An option word that is not literal makes the string unknown.
func shellCommandString(args []shell.Word) (shell.Word, bool) {
	hasC := false
	for i := 0; i < len(args); i++ {
		w := args[i]
		if !w.Literal {
			if hasC || w.Prefix == "" || strings.HasPrefix(w.Prefix, "-") || strings.HasPrefix(w.Prefix, "+") {
				return shell.Word{}, true // unknown option or string
			}
			return shell.Word{}, false
		}
		v := w.Value
		if v == "--" || v == "-" {
			if hasC && i+1 < len(args) {
				return args[i+1], true
			}
			return shell.Word{}, hasC
		}
		if len(v) > 1 && (v[0] == '-' || v[0] == '+') {
			if v[1] != '-' && strings.ContainsRune(v[1:], 'c') && v[0] == '-' {
				hasC = true
			}
			if v[1:] == "o" || v[1:] == "O" {
				i++ // option argument
			}
			continue
		}
		if hasC {
			return w, true
		}
		return shell.Word{}, false
	}
	return shell.Word{}, hasC
}

// --- matching with unknown words ---

// couldBeName reports whether w could be the command name (by base name,
// case-folded, so /bin/rm and RM are rm). name is lower case.
func couldBeName(w shell.Word, name string) bool {
	if w.Literal {
		return w.Value == name || commandBase(w.Value) == name
	}
	return true
}

// couldEqual reports whether w could be exactly s.
func couldEqual(w shell.Word, s string) bool {
	if w.Literal {
		return w.Value == s
	}
	return w.Unbounded || strings.HasPrefix(s, w.Prefix)
}

// couldBeOption reports whether some field of w could start with "-".
func couldBeOption(w shell.Word) bool {
	if w.Literal {
		return strings.HasPrefix(w.Value, "-")
	}
	if w.Unbounded {
		return true
	}
	if w.Tilde {
		return false
	}
	return w.Prefix == "" || strings.HasPrefix(w.Prefix, "-")
}

func anySplit(ws []shell.Word) bool {
	for _, w := range ws {
		if w.Split {
			return true
		}
	}
	return false
}

// literalValues returns the values of the literal words.
func literalValues(ws []shell.Word) []string {
	var out []string
	for _, w := range ws {
		if w.Literal {
			out = append(out, w.Value)
		}
	}
	return out
}

// hasFlag reports whether args (known values) contain one of flags,
// including a long option abbreviated to a prefix of it, which git and
// GNU getopt accept (--force-w for --force-with-lease, --h for --hard).
func hasFlag(args []string, flags []string) bool {
	if rules.HasAnyFlag(args, flags...) {
		return true
	}
	for _, a := range args {
		if a == "--" {
			return false
		}
		name, _, _ := strings.Cut(a, "=")
		if len(name) < len("--x") || !strings.HasPrefix(name, "--") {
			continue
		}
		for _, f := range flags {
			if strings.HasPrefix(f, "--") && strings.HasPrefix(f, name) {
				return true
			}
		}
	}
	return false
}

// couldHaveFlag reports whether args could contain one of flags.
func couldHaveFlag(args []shell.Word, flags []string) bool {
	if hasFlag(literalValues(args), flags) {
		return true
	}
	for _, w := range args {
		if !w.Literal && couldBeOption(w) {
			return true
		}
	}
	return false
}

// couldMatchCommand reports whether inv could be name [sub] ... with an
// argument after them for which arg reports true. A nil arg matches any
// command that has the name and subcommand.
func couldMatchCommand(inv invocation, name, sub string, arg func(args []shell.Word) bool) bool {
	if len(inv) == 0 || !couldBeName(inv[0], name) {
		return false
	}
	if inv[0].Split && !inv[0].Literal {
		return true // the name word alone may expand to the whole command
	}
	args := []shell.Word(inv[1:])
	if sub != "" {
		if anySplit(args) {
			// Positions are uncertain: any word could be the subcommand.
			found := false
			for _, w := range args {
				if couldEqual(w, sub) || w.Split {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		} else {
			if len(args) == 0 || !couldEqual(args[0], sub) {
				return false
			}
			args = args[1:]
		}
	}
	return arg == nil || arg(args)
}
