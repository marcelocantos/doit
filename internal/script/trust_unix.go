// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package script

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// trustedExecutable returns the real path of the program at path when
// nobody but root can change what runs there: the file and every
// directory above it are owned by root and not writable by group or
// others. A program the agent's user could replace (a file in the
// working directory, under the home directory, in a Homebrew prefix the
// user owns) is not one doit can vouch for.
func trustedExecutable(path string) (string, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	real, err = filepath.Abs(real)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(real)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return "", fmt.Errorf("%s is not an executable file", real)
	}
	for p := real; ; p = filepath.Dir(p) {
		fi, err := os.Stat(p)
		if err != nil {
			return "", err
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return "", fmt.Errorf("%s: cannot read its owner", p)
		}
		if st.Uid != 0 {
			return "", fmt.Errorf("%s is not owned by root", p)
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return "", fmt.Errorf("%s is writable by users other than root", p)
		}
		if p == filepath.Dir(p) {
			return real, nil
		}
	}
}
