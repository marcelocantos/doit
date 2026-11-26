// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

// Package script detects shell-script invocations in command strings,
// computes content hashes, extracts previews, and persists user approvals.
//
// The detection scope is deliberately conservative: only "plain" command
// forms are recognised as script invocations (explicit interpreter +
// path, or direct execution of a file with a shell shebang). Commands
// with shell metacharacters (pipelines, redirects, compound statements,
// subshells, variable expansion) fall through to normal policy, because
// the script-hash gate cannot reason about what the shell might do
// around the script.
package script

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// Invocation describes a detected script invocation.
type Invocation struct {
	// Interpreter is "bash", "sh", "zsh", or "direct" (for ./foo).
	Interpreter string
	// ResolvedPath is the absolute path to the script on disk.
	ResolvedPath string
	// OriginalArg is the script argument as it appeared in the command.
	// It becomes the script's $0, exactly as a shell would set it.
	OriginalArg string
	// Program is the interpreter as written ("bash", "/bin/bash"), or
	// for direct execution as the shebang names it ("/bin/sh", or "bash"
	// for "#!/usr/bin/env bash"). It becomes the interpreter's argv[0].
	Program string
	// InterpreterPath is the real path of the program that runs: a file
	// that only root can change (see trustedExecutable). The gate
	// executes this path, never a fresh PATH lookup, and an approval is
	// for this interpreter and these bytes together (ApprovalKey).
	InterpreterPath string
	// shebangFlags are the options on a direct script's shebang line.
	shebangFlags []string
	// Flags are interpreter options that appeared before the script path.
	Flags []string
	// Args are the arguments that followed the script path.
	Args []string
}

// MaxBytes is the largest script the gate runs. The approved bytes are
// passed to the interpreter as one argument, and Linux limits a single
// argument to 128 KiB including its terminating NUL.
const MaxBytes = 128*1024 - 1

// shells are the interpreters the gate recognises.
var shells = []string{"bash", "sh", "zsh"}

func isShell(name string) bool {
	for _, s := range shells {
		if name == s {
			return true
		}
	}
	return false
}

// checkOption accepts an interpreter option cluster such as -x or -eu.
// Only -e -u -x -v -n: they take no argument and do not change which
// program runs or where its commands are read from. Any other flag
// (-l, -k, -c, -o, long options, a lone dash) is refused. The approval
// is of the script bytes under one interpreter, so a flag the gate
// accepted would otherwise be covered by that approval.
func checkOption(opt string) error {
	if len(opt) >= 2 && opt[0] == '-' && opt[1] != '-' && strings.ContainsRune(opt[1:], 'c') {
		return fmt.Errorf("interpreter option %q runs inline code, not a script file. doit already runs every command with sh -c, so send the inner command itself as the command (policy then checks it like any other); for syntax sh lacks, put the code in a script file and have its content approved", opt)
	}
	if len(opt) < 2 || opt[0] != '-' || opt[1] == '-' {
		return fmt.Errorf("unsupported interpreter option %q", opt)
	}
	for _, c := range opt[1:] {
		if !strings.ContainsRune("euxvn", c) {
			return fmt.Errorf("unsupported interpreter option %q", opt)
		}
	}
	return nil
}

// Command returns the argv that runs body, the bytes that were read and
// hashed, as this invocation would have run the file:
//
//	<interpreter> [options] -c <body> <path as written> <args...>
//
// The bytes travel in the argument vector, so later writes to the file
// cannot change what runs, and $0 is the path as written, so
// dirname "$0" is the script's real directory.
//
// argv[0] is the interpreter as written; the program that runs is
// inv.InterpreterPath. A direct script's bytes must still name the
// interpreter that was resolved when it was detected.
func (inv *Invocation) Command(body []byte) ([]string, error) {
	if err := CheckRunnable(body); err != nil {
		return nil, err
	}
	var argv []string
	if inv.Interpreter == "direct" {
		prog, shell, err := parseShebang(body)
		if err != nil {
			return nil, err
		}
		if !shell {
			return nil, errors.New("script has no shell shebang")
		}
		name, flags := shebangProgram(prog)
		if name != inv.Program || !slices.Equal(flags, inv.shebangFlags) {
			return nil, errors.New("script's shebang changed while it was being read")
		}
		argv = append(append(argv, name), flags...)
	} else {
		argv = append(append(argv, inv.Program), inv.Flags...)
	}
	argv = append(argv, "-c", string(body), inv.OriginalArg)
	return append(argv, inv.Args...), nil
}

// shebangProgram returns the interpreter a shebang names and its
// options: "#!/usr/bin/env bash" names bash, found on PATH.
func shebangProgram(fields []string) (string, []string) {
	if filepath.Base(fields[0]) == "env" && len(fields) == 2 {
		return fields[1], nil
	}
	return fields[0], fields[1:]
}

// ApprovalKey identifies what a script approval allows to run: these
// bytes, run by the interpreter at interpreterPath. Approving a script
// for one interpreter does not approve it for another.
func ApprovalKey(interpreterPath string, body []byte) string {
	h := sha256.New()
	h.Write([]byte("doit script approval v2\x00"))
	h.Write([]byte(interpreterPath))
	h.Write([]byte{0})
	h.Write(body)
	return HashPrefix + hex.EncodeToString(h.Sum(nil))
}

// ResolveInterpreter returns the real path of the root-owned program an
// interpreter as written (a bare name, or an absolute path) runs as.
func ResolveInterpreter(program string) (string, error) {
	if filepath.IsAbs(program) {
		return trustedExecutable(program)
	}
	return resolveInterpreter(program)
}

// resolveInterpreter returns the real path of the root-owned program a
// bare interpreter name (bash, sh, zsh) runs as: the first candidate on
// PATH that only root can change. Candidates the user could replace
// (~/.local/bin/bash, a user-owned Homebrew prefix, a relative PATH
// entry) are passed over.
func resolveInterpreter(name string) (string, error) {
	var skipped []string
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		if dir == "" || !filepath.IsAbs(dir) {
			continue
		}
		cand := filepath.Join(dir, name)
		if info, err := os.Stat(cand); err != nil || !info.Mode().IsRegular() {
			continue
		}
		real, err := trustedExecutable(cand)
		if err == nil {
			return real, nil
		}
		skipped = append(skipped, fmt.Sprintf("%s (%v)", cand, err))
	}
	if len(skipped) > 0 {
		return "", fmt.Errorf("no %s on PATH that only root can change; doit runs an approved script only with an interpreter the agent cannot replace, and passed over %s", name, strings.Join(skipped, ", "))
	}
	return "", fmt.Errorf("no %s on PATH", name)
}

// CheckRunnable refuses scripts that cannot run as their approved bytes
// with the same meaning.
func CheckRunnable(body []byte) error {
	if len(body) > MaxBytes {
		return fmt.Errorf("script is larger than %d bytes; doit runs the approved bytes as a single argument", MaxBytes)
	}
	if bytes.IndexByte(body, 0) >= 0 {
		return errors.New("script contains NUL bytes")
	}
	// The body follows -c in the argument vector. bash, sh, zsh and dash
	// read one that starts with - or + as more options ("--", "-", "-e",
	// "+x"), and then run the next argument, the script's path as written,
	// as the command string instead of the approved bytes.
	if len(body) > 0 && (body[0] == '-' || body[0] == '+') {
		return errors.New("script starts with - or +, which the interpreter would read as an option rather than as the script; start it with a shebang or a comment line")
	}
	// bash leaves BASH_SOURCE empty for a -c string, so a script that
	// finds its siblings with dirname "${BASH_SOURCE[0]}" would silently
	// use the working directory instead.
	if bytes.Contains(body, []byte("BASH_SOURCE")) {
		return errors.New(`script uses BASH_SOURCE, which doit cannot preserve while running the approved bytes; use "$0", which doit sets to the script path`)
	}
	return nil
}

// shellMetacharacters that, if present outside quotes, disqualify a
// command from script-hash gating. These forms imply the shell is doing
// work beyond a single invocation, which the gate cannot reason about. An
// unquoted newline separates commands, like ;.
const shellMetacharacters = "|&;<>()`$\n"

// Detect inspects a command string and returns the script invocation if
// the command is a plain script execution the gate should handle.
//
// Returns (nil, nil) if the command is not a script invocation (and
// policy should proceed normally). Returns (nil, err) if the command
// looks like a script invocation but the file can't be resolved or
// read — the caller should surface this as a denial, since we cannot
// prove the content is trusted.
func Detect(command, cwd string) (*Invocation, error) {
	words, ok := tokenize(command)
	if !ok {
		return nil, nil
	}
	if len(words) == 0 {
		return nil, nil
	}
	tokens := make([]string, len(words))
	for i, w := range words {
		tokens[i] = w.text
	}

	interpreter, program, scriptArg, flags, args := scriptTargetFrom(tokens)
	if scriptArg == "" {
		return nil, nil
	}
	// The gate passes these words to the interpreter itself, with no shell
	// in between, so it can only accept words the shell would pass as
	// they are.
	for _, w := range words {
		if w.expansion != "" {
			return nil, fmt.Errorf("%s contains %s. doit runs gated scripts without a shell and passes each word exactly as written, so it refuses this rather than pass the unexpanded text; to pass the text literally, quote it (for example %s), otherwise write out the value it should expand to", w.raw, w.expansion, shellQuote(w.text))
		}
	}
	for _, opt := range flags {
		if err := checkOption(opt); err != nil {
			return nil, err
		}
	}

	// The interpreter must be one doit can vouch for: a bare bash, sh or
	// zsh, resolved to a root-owned program, or an absolute path to one.
	// Any other program named bash (./bash, /tmp/bash) is an ordinary
	// program, and its invocation goes to policy like any other.
	var interpPath string
	if interpreter != "direct" {
		switch {
		case filepath.IsAbs(program):
			real, err := trustedExecutable(program)
			if err != nil {
				return nil, nil
			}
			interpPath = real
		case strings.ContainsRune(program, '/'):
			return nil, nil
		default:
			real, err := resolveInterpreter(program)
			if err != nil {
				return nil, err
			}
			interpPath = real
		}
	}
	resolved, err := resolveScriptPath(scriptArg, cwd)
	if err != nil {
		return nil, err
	}

	var shebangFlags []string
	if interpreter == "direct" {
		prog, err := fileShellShebang(resolved)
		if err != nil {
			return nil, err
		}
		if prog == nil {
			return nil, nil
		}
		name, opts := shebangProgram(prog)
		switch {
		case filepath.IsAbs(name):
			real, err := trustedExecutable(name)
			if err != nil {
				return nil, fmt.Errorf("script %s names interpreter %s, which doit cannot vouch for (%v); doit runs an approved script only with an interpreter only root can change", resolved, name, err)
			}
			interpPath = real
		case strings.ContainsRune(name, '/'):
			return nil, fmt.Errorf("script %s names interpreter %s by a relative path", resolved, name)
		default:
			real, err := resolveInterpreter(name)
			if err != nil {
				return nil, err
			}
			interpPath = real
		}
		program, shebangFlags = name, opts
	}

	return &Invocation{
		Interpreter:     interpreter,
		ResolvedPath:    resolved,
		OriginalArg:     scriptArg,
		Program:         program,
		InterpreterPath: interpPath,
		shebangFlags:    shebangFlags,
		Flags:           flags,
		Args:            args,
	}, nil
}

// scriptTargetFrom inspects already-tokenised args and returns the
// interpreter label, the interpreter as written, the script argument, and
// the options before and arguments after it. scriptArg is "" when the
// command is not a recognised script invocation.
func scriptTargetFrom(tokens []string) (interpreter, program, scriptArg string, flags, args []string) {
	head := tokens[0]
	if base := filepath.Base(head); isShell(base) {
		for i, tok := range tokens[1:] {
			if strings.HasPrefix(tok, "-") {
				flags = append(flags, tok)
				continue
			}
			return base, head, tok, flags, tokens[i+2:]
		}
		return "", "", "", nil, nil
	}
	if strings.HasPrefix(head, "./") || strings.HasPrefix(head, "../") || strings.HasPrefix(head, "/") {
		return "direct", "", head, nil, tokens[1:]
	}
	return "", "", "", nil, nil
}

// word is one shell word of a command: its text after quote removal, the
// text as written, and the first expansion the shell would perform on it
// ("" when the shell would pass the text as it is).
type word struct {
	text      string
	raw       string
	expansion string
}

// tokenize splits a command string into words as sh does for the forms
// it accepts: blanks separate words; single quotes, double quotes and
// backslashes quote; quote removal follows POSIX, including empty quoted
// words and backslash-newline line continuation. Returns (nil, false) if
// the command contains shell metacharacters outside quotes (pipelines,
// redirects, separators, substitutions): such commands are out of scope
// for the script-hash gate. A word the shell would still expand (tilde,
// glob, brace, a parameter or command substitution inside double quotes,
// or a comment) is returned with its expansion named, for the caller to
// refuse.
func tokenize(s string) ([]word, bool) {
	var words []word
	var cur strings.Builder
	var expansion string
	start := -1 // byte offset where the current word began; -1 between words
	inSingle, inDouble := false, false
	flush := func(end int) {
		if start >= 0 {
			words = append(words, word{text: cur.String(), raw: s[start:end], expansion: expansion})
		}
		cur.Reset()
		expansion = ""
		start = -1
	}
	mark := func(what string) {
		if expansion == "" {
			expansion = what
		}
	}

	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
		case inDouble:
			switch {
			case c == '"':
				inDouble = false
			case c == '\\' && i+1 < len(s) && strings.IndexByte("$`\"\\\n", s[i+1]) >= 0:
				// Inside double quotes a backslash quotes only these; a
				// backslash-newline is removed.
				if s[i+1] != '\n' {
					cur.WriteByte(s[i+1])
				}
				i++
			case c == '$' || c == '`':
				mark("a substitution inside double quotes, which the shell would replace with its value")
				cur.WriteByte(c)
			default:
				cur.WriteByte(c)
			}
		case c == ' ' || c == '\t':
			flush(i)
		case c == '\\' && i+1 < len(s) && s[i+1] == '\n':
			// Line continuation: removed, and it does not end the word.
			i++
		case strings.IndexByte(shellMetacharacters, c) >= 0:
			return nil, false
		default:
			if start < 0 {
				start = i
				if c == '~' {
					mark("a leading tilde, which the shell would expand to a home directory")
				}
				if c == '#' {
					mark("a leading #, which makes the shell ignore the rest of the line")
				}
			}
			switch c {
			case '\'':
				inSingle = true
			case '"':
				inDouble = true
			case '\\':
				if i+1 < len(s) {
					i++
					cur.WriteByte(s[i])
				} else {
					cur.WriteByte(c)
				}
			case '*', '?', '[':
				mark("a glob character, which the shell would expand to matching file names")
				cur.WriteByte(c)
			case '{':
				mark("a brace, which the shell would expand into several words")
				cur.WriteByte(c)
			default:
				cur.WriteByte(c)
			}
		}
	}
	if inSingle || inDouble {
		return nil, false
	}
	flush(len(s))
	return words, true
}

// shellQuote quotes s for sh with single quotes.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// resolveScriptPath resolves scriptArg against cwd, requiring that the
// result points at an existing regular file.
func resolveScriptPath(scriptArg, cwd string) (string, error) {
	path := scriptArg
	if !filepath.IsAbs(path) {
		if cwd == "" {
			wd, err := os.Getwd()
			if err != nil {
				return "", fmt.Errorf("resolve script path: %w", err)
			}
			cwd = wd
		}
		path = filepath.Join(cwd, path)
	}
	path = filepath.Clean(path)

	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("stat script %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("script %s is not a regular file", path)
	}
	return path, nil
}

// fileShellShebang returns the shebang fields when the file starts with
// a shebang that names bash, sh, or zsh as the interpreter (nil when it
// does not), and an error if it does but in a form the gate cannot run.
func fileShellShebang(path string) ([]string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open script %s: %w", path, err)
	}
	defer f.Close()

	buf := make([]byte, 256)
	n, err := f.Read(buf)
	if err != nil && n == 0 {
		return nil, fmt.Errorf("read script %s: %w", path, err)
	}
	prog, shell, err := parseShebang(buf[:n])
	if err != nil || !shell {
		return nil, err
	}
	return prog, nil
}

// parseShebang returns the program and options the kernel would start for
// body's shebang line. shell is false when the line does not name bash,
// sh or zsh. An error means it does, in a form the gate refuses: options
// on an env line (env -S ...), or shebang arguments that are not plain
// option clusters. Arguments are split on whitespace, as macOS does.
func parseShebang(body []byte) (argv []string, shell bool, err error) {
	line := string(body)
	if nl := strings.IndexByte(line, '\n'); nl >= 0 {
		line = line[:nl]
	}
	if !strings.HasPrefix(line, "#!") {
		return nil, false, nil
	}
	fields := strings.Fields(line[2:])
	if len(fields) == 0 {
		return nil, false, nil
	}
	if filepath.Base(fields[0]) == "env" {
		for i, f := range fields[1:] {
			if strings.HasPrefix(f, "-") {
				continue
			}
			if !isShell(filepath.Base(f)) {
				return nil, false, nil
			}
			if i != 0 || len(fields) != 2 {
				return nil, true, fmt.Errorf("unsupported shebang %q", line)
			}
			return fields, true, nil
		}
		return nil, false, nil
	}
	if !isShell(filepath.Base(fields[0])) {
		return nil, false, nil
	}
	for _, opt := range fields[1:] {
		if err := checkOption(opt); err != nil {
			return nil, true, fmt.Errorf("unsupported shebang %q: %w", line, err)
		}
	}
	return fields, true, nil
}
