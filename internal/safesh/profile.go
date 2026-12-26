// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

import (
	"path/filepath"
	"strconv"
	"strings"
)

// SandboxExec is the program that applies a seatbelt profile.
const SandboxExec = "/usr/bin/sandbox-exec"

// Profile returns the seatbelt profile for one external program.
//
// Reads, the network and process control are left alone. Writes are
// denied everywhere, then allowed in the policy's folders. Inside the
// projects folders removing and renaming are denied, then allowed in
// scope: the command's own project. Removing and renaming are then
// denied again for the kept paths. Later rules win.
func (p *Policy) Profile(scope []string) string {
	var b strings.Builder
	sub := func(paths []string) {
		for _, path := range paths {
			b.WriteString(" (subpath " + strconv.Quote(path) + ")")
		}
	}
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
	// Last, so no scope reaches them: the kept paths, and each folder on
	// the way to one, which could otherwise be renamed away whole.
	if kept := p.kept(); len(kept) > 0 {
		b.WriteString("(deny file-write-unlink")
		sub(kept)
		seen := map[string]bool{}
		for _, k := range kept {
			for dir := filepath.Dir(k); dir != "/" && !seen[dir]; dir = filepath.Dir(dir) {
				seen[dir] = true
				b.WriteString(" (literal " + strconv.Quote(dir) + ")")
			}
		}
		b.WriteString(")\n")
	}
	return b.String()
}
