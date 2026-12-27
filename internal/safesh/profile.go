// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

import (
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"
)

// SandboxExec is the program that applies a seatbelt profile.
const SandboxExec = "/usr/bin/sandbox-exec"

// profileSafe reports whether path can be written into a profile so
// that the kernel reads back exactly this path: no control character,
// and valid text. Any other path is kept out of profiles altogether.
func profileSafe(path string) bool {
	if !utf8.ValidString(path) {
		return false
	}
	for _, r := range path {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// quote spells path as a profile string. The profile language reads a
// backslash before a quote or a backslash; nothing else is escaped, and
// profileSafe keeps out what would need to be.
func quote(path string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(path) + `"`
}

// pattern spells path as the start of a profile regular expression.
func pattern(path string) string {
	var b strings.Builder
	for _, r := range path {
		switch {
		case r == '"':
			b.WriteByte('.') // any one character: wider, and never ends the string
		case strings.ContainsRune(`\.[]{}()*+?^$|`, r):
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// objectName matches the rest of a loose object's name after its
// two-character folder: 38 hexadecimal digits or more (SHA-1, SHA-256).
var objectName = strings.Repeat("[0-9a-f]", 38) + "[0-9a-f]*"

// Profile returns the seatbelt profile for one external program.
//
// Reads, the network and process control are left alone. Writes are
// denied everywhere, then allowed in the policy's folders. Inside the
// projects folders removing and renaming are denied, then allowed in
// scope: the command's own project. Then removing and renaming are
// denied again, whatever the scope, for the kept paths, for every
// listed folder and each folder on the way to one (which could
// otherwise be renamed away whole, taking a projects folder inside a
// state folder with it), and for the objects of every repository under
// a projects folder. Later rules win.
func (p *Policy) Profile(scope []string) string {
	var b strings.Builder
	sub := func(paths []string) {
		for _, path := range paths {
			b.WriteString(" (subpath " + quote(path) + ")")
		}
	}
	scope = slices.DeleteFunc(slices.Clone(scope), func(path string) bool { return !profileSafe(path) })
	b.WriteString("(version 1)\n(allow default)\n(deny file-write*)\n")
	b.WriteString("(allow file-write* (subpath \"/dev\"))\n")
	b.WriteString("(allow file-write*")
	sub(p.roots())
	b.WriteString(")\n")
	if len(p.Projects) > 0 {
		b.WriteString("(deny file-write-unlink")
		sub(p.Projects)
		b.WriteString(")\n")
	}
	if len(scope) > 0 {
		b.WriteString("(allow file-write-unlink")
		sub(scope)
		b.WriteString(")\n")
	}
	b.WriteString("(deny file-write-unlink")
	sub(p.kept())
	seen := map[string]bool{}
	for _, listed := range append(p.roots(), p.NeverRemove...) {
		for dir := listed; dir != "/" && !seen[dir]; dir = filepath.Dir(dir) {
			seen[dir] = true
			b.WriteString(" (literal " + quote(dir) + ")")
		}
	}
	// A repository's objects are its commits. Git adds an object under a
	// temporary name and gives it its final name once; only a prune or a
	// repack removes one, and those are left to the owner's own shell.
	// Refs cannot be kept the same way: git replaces a ref by renaming a
	// lock file over it, which is a removal to the kernel.
	//
	// Kept under every projects folder, at any depth, not only in the
	// repositories in scope: a repository inside the project in scope (a
	// nested clone, a submodule's own history) and every repository of a
	// projects folder that is itself a project are within the scope's
	// reach, and their commits are no more replaceable.
	for _, dir := range p.Projects {
		objects := pattern(dir) + "/(.*/)?objects/"
		b.WriteString(" (regex #\"^" + objects + "[0-9a-f][0-9a-f]/" + objectName + "$\")")
		b.WriteString(" (regex #\"^" + objects + "pack/pack-[^/]+$\")")
	}
	b.WriteString(")\n")
	return b.String()
}
