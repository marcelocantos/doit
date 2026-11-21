// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"os"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/marcelocantos/doit/internal/shell"
)

// fold returns s in a form equal for every spelling a case-insensitive
// volume treats as the same name: each rune is replaced by the smallest
// rune of its Unicode simple case-folding orbit, lower-cased. APFS
// resolves /USR and /uſr (U+017F, which folds to s) to /usr on this
// Mac's system volume, so protected paths and command names are compared
// folded. On a case-sensitive volume this only makes the deny rules see
// more; the allow rules compare exact words and never use it.
func fold(s string) string {
	ascii := true
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			ascii = false
			break
		}
	}
	if ascii {
		return strings.ToLower(s)
	}
	var b strings.Builder
	for _, r := range s {
		m := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < m {
				m = f
			}
		}
		b.WriteRune(unicode.ToLower(m))
	}
	return b.String()
}

// maxScopeDirs bounds the directories a request's cd commands can reach
// before doit gives up and treats the directory as unknown.
const maxScopeDirs = 256

// rmScope is what one request's removals are relative to: the
// directories its commands may run in and the names that may run rm.
type rmScope struct {
	// reqDirs is the request's own directory, as given and with
	// symlinks resolved (nil when it cannot be known).
	reqDirs []string
	// dirs is every directory a command may run in: reqDirs and each
	// directory a cd, pushd, env -C or sudo -D anywhere in the request
	// may change to. Order is not modelled: a change anywhere counts for
	// every command, which can only make the rule see more.
	dirs []string
	// unknownDir is true when a command may run in a directory doit
	// cannot know (cd with no operand, cd -, an expansion, CDPATH).
	unknownDir bool
	// rmNames holds the folded base names made to run rm in the request
	// (hash -p /bin/rm NAME, ln -s /bin/rm NAME, cp /bin/rm NAME).
	rmNames map[string]bool
	// anyRm is true when such a name cannot be known.
	anyRm bool
}

// newRmScope reads the directory changes and rm names of invs.
func newRmScope(req *Request, invs []invocation) *rmScope {
	sc := &rmScope{reqDirs: workingDirs(req.Cwd), rmNames: map[string]bool{}}
	if sc.reqDirs == nil {
		sc.unknownDir = true
	}
	sc.dirs = append(sc.dirs, sc.reqDirs...)
	// CDPATH makes `cd name` search other directories; doit does not
	// model a value set in the command, and reads its own.
	cdpath := mayRebind(req, invs, "CDPATH")
	var bases []string
	if v := os.Getenv("CDPATH"); v != "" {
		bases = filepath.SplitList(v)
	}
	// ~ and a bare cd mean $HOME, which sh -c inherits from doit unless
	// the command itself may set HOME.
	home := ""
	if !mayRebind(req, invs, "HOME") {
		home = os.Getenv("HOME")
	}
	var targets []string
	for _, inv := range invs {
		t, unknown := dirChange(inv, home)
		if unknown {
			sc.unknownDir = true
		}
		if t != "" {
			if cdpath && !filepath.IsAbs(t) {
				sc.unknownDir = true
				continue
			}
			targets = append(targets, t)
		}
		sc.addRmNames(inv)
	}
	// Each pass follows one more cd in a chain (cd /usr; cd ..).
	seen := map[string]bool{}
	for _, d := range sc.dirs {
		seen[d] = true
	}
	add := func(d string) {
		if !seen[d] {
			seen[d] = true
			sc.dirs = append(sc.dirs, d)
		}
	}
	for range len(targets) {
		before := len(sc.dirs)
		for _, t := range targets {
			from := sc.dirs
			if filepath.IsAbs(t) {
				from = []string{"/"}
			} else {
				from = append(append([]string{}, from...), bases...)
			}
			for _, d := range from {
				p := filepath.Join(d, t) // logical, as cd does by default
				add(p)
				if real, err := filepath.EvalSymlinks(d + "/" + t); err == nil { // physical, cd -P
					add(real)
				}
			}
			if len(sc.dirs) > maxScopeDirs {
				sc.unknownDir = true
				return sc
			}
		}
		if len(sc.dirs) == before {
			break
		}
	}
	return sc
}

// mayRebind reports whether the request may give the variable name a
// value of its own. The name in the command's text counts (HOME=/x,
// ${HOME:=/x}, for HOME in ...), and so does the name in any word after
// quote removal, which is how the shell reads it: export "HO""ME=/" and
// read HO\ME set HOME without the text saying HOME. A declaration or
// reader whose operand names a variable doit cannot read (export "$v"=/)
// may be setting it too.
func mayRebind(req *Request, invs []invocation, name string) bool {
	if strings.Contains(req.Command, name) {
		return true
	}
	for _, inv := range invs {
		for _, w := range inv {
			if w.Literal && strings.Contains(w.Value, name) {
				return true
			}
		}
		if len(inv) == 0 || !inv[0].Literal {
			continue
		}
		base := commandBase(inv[0].Value)
		if !declarations[base] && !readers[base] && base != "env" {
			continue
		}
		for i, w := range inv[1:] {
			// FOO="$x" names FOO whatever $x is; "$v"=x could name
			// anything.
			if w.Literal || strings.Contains(w.Prefix, "=") {
				continue
			}
			// printf names a variable only after -v (inv[i] is the
			// word before w).
			if base == "printf" && (i == 0 || inv[i].Value != "-v") {
				continue
			}
			return true
		}
	}
	return false
}

// Options of env and sudo that take the next word as their argument,
// by short letter and by long name. A word skipped as such an argument
// is not mistaken for the command, so the directory option after it
// (sudo -u root -D /) is still read.
const (
	envShortWithArg  = "uPSLU"
	sudoShortWithArg = "aCcghpRrTtUu"
)

var (
	envLongWithArg  = map[string]bool{"--unset": true, "--split-string": true, "--argv0": true}
	sudoLongWithArg = map[string]bool{
		"--auth-type": true, "--close-from": true, "--login-class": true, "--group": true,
		"--host": true, "--prompt": true, "--chroot": true, "--role": true,
		"--command-timeout": true, "--type": true, "--other-user": true, "--user": true,
	}
)

// dirChange returns the directory inv changes to, or unknown when it
// changes to one doit cannot know. home is $HOME ("" when unknown). cd and pushd change the shell's
// directory; env -C/--chdir and sudo -D/--chdir change the directory of
// the command they run.
func dirChange(inv invocation, home string) (target string, unknown bool) {
	if len(inv) == 0 || !inv[0].Literal {
		return "", false
	}
	operand := func(w shell.Word) (string, bool) {
		if w.Literal {
			return w.Value, false
		}
		// ~ or ~/path, with nothing else expanded in the word.
		if w.Tilde && home != "" && !w.Glob && !w.Brace && !w.Split && !strings.ContainsAny(w.Value, "$`") {
			if w.Value == "~" {
				return home, false
			}
			if rest, ok := strings.CutPrefix(w.Value, "~/"); ok {
				return filepath.Join(home, rest), false
			}
		}
		return "", true
	}
	args := inv[1:]
	switch commandBase(inv[0].Value) {
	case "cd", "pushd", "chdir":
		for len(args) > 0 && args[0].Literal && len(args[0].Value) > 1 && args[0].Value[0] == '-' {
			if args[0].Value == "--" {
				args = args[1:]
				break
			}
			args = args[1:] // -L, -P, -e, -@
		}
		if len(args) == 0 {
			// cd alone goes to $HOME; pushd alone swaps two directories
			// already in scope.
			if commandBase(inv[0].Value) == "pushd" {
				return "", false
			}
			return home, home == ""
		}
		w := args[0]
		if w.Literal && w.Value == "-" {
			return "", true // $OLDPWD, which the shell inherits
		}
		if w.Literal && commandBase(inv[0].Value) == "pushd" && (strings.HasPrefix(w.Value, "+") || strings.HasPrefix(w.Value, "-")) {
			return "", false // pushd +N and -N rotate the stack
		}
		return operand(w)
	case "env", "sudo":
		chdir, shortWithArg, longWithArg := byte('C'), envShortWithArg, envLongWithArg
		if commandBase(inv[0].Value) == "sudo" {
			chdir, shortWithArg, longWithArg = 'D', sudoShortWithArg, sudoLongWithArg
		}
		next := func(i int) (string, bool) {
			if i+1 < len(args) {
				return operand(args[i+1])
			}
			return "", false
		}
		for i := 0; i < len(args); i++ {
			w := args[i]
			if !w.Literal {
				if couldBeOption(w) {
					return "", true
				}
				return "", false
			}
			v := w.Value
			if v == "--" || !strings.HasPrefix(v, "-") {
				return "", false // the assignments and the command follow
			}
			if strings.HasPrefix(v, "--") {
				// GNU getopt accepts a long option cut short (--chd).
				name, value, attached := strings.Cut(v, "=")
				switch {
				case len(name) >= len("--c") && strings.HasPrefix("--chdir", name):
					if attached {
						return value, false
					}
					return next(i)
				case !attached && longWithArg[name]:
					i++
				}
				continue
			}
			// A cluster of short options: -iC DIR, -nD DIR, -uroot.
			for j := 1; j < len(v); j++ {
				if v[j] == chdir {
					if rest := v[j+1:]; rest != "" {
						return rest, false
					}
					return next(i)
				}
				if strings.IndexByte(shortWithArg, v[j]) >= 0 {
					if j == len(v)-1 {
						i++ // its argument is the next word
					}
					break
				}
			}
		}
	}
	return "", false
}

// addRmNames records names inv makes run rm: hash -p PATH NAME..., and a
// link or copy of rm made by ln, cp or install. A copy made from a path
// doit cannot read (cp "$x" y) is not followed.
func (sc *rmScope) addRmNames(inv invocation) {
	if len(inv) == 0 || !inv[0].Literal {
		return
	}
	isRm := func(w shell.Word) bool {
		return w.Literal && (commandBase(w.Value) == "rm" || resolvesToRm(w.Value, ""))
	}
	name := func(w shell.Word) {
		if !w.Literal {
			sc.anyRm = true
			return
		}
		sc.rmNames[fold(filepath.Base(strings.TrimRight(w.Value, "/")))] = true
	}
	args := inv[1:]
	switch commandBase(inv[0].Value) {
	case "hash":
		for i := 0; i < len(args); i++ {
			if args[i].Literal && args[i].Value == "-p" && i+1 < len(args) {
				if !args[i+1].Literal || isRm(args[i+1]) {
					for _, w := range args[i+2:] {
						name(w)
					}
				}
				return
			}
		}
	case "ln", "cp", "install", "link", "mv":
		var operands []shell.Word
		for _, w := range args {
			if w.Literal && strings.HasPrefix(w.Value, "-") && w.Value != "-" {
				continue
			}
			operands = append(operands, w)
		}
		if len(operands) < 2 {
			return
		}
		for _, src := range operands[:len(operands)-1] {
			if isRm(src) {
				name(operands[len(operands)-1])
				return
			}
		}
	}
}

// isRmName reports whether a command name may run rm because of a name
// the request itself made.
func (sc *rmScope) isRmName(w shell.Word) bool {
	if sc.anyRm {
		return true
	}
	return w.Literal && sc.rmNames[fold(filepath.Base(w.Value))]
}

// followDirs returns the directories a symlink in arg is looked up from:
// none needed for an absolute path ("" stands for any), every directory
// in scope for a relative one.
func (sc *rmScope) followDirs(arg string) []string {
	if filepath.IsAbs(arg) {
		if len(sc.dirs) > 0 {
			return sc.dirs[:1]
		}
		return []string{""}
	}
	return sc.dirs
}

// resolvesToRm reports whether name is a symlink to rm from any
// directory a command may run in.
func (sc *rmScope) resolvesToRm(name string) bool {
	if !strings.Contains(name, "/") || filepath.IsAbs(name) {
		return resolvesToRm(name, "")
	}
	for _, d := range sc.dirs {
		if resolvesToRm(name, d) {
			return true
		}
	}
	return false
}
