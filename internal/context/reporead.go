// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package context

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// AllowedFiles is the hardcoded allowlist of files that the gatekeeper may
// read for claim verification. The list is intentionally narrow: only files
// that are routinely needed to verify agent justifications (generated-dir
// claims, build-system claims, project config) are included.
//
// No executable code files (*.go, *.rs, *.py, …) are allowed — the
// gatekeeper only needs to read configuration and manifests, not source.
var AllowedFiles = []string{
	".gitignore",
	"Makefile",
	"makefile",
	"go.mod",
	"package.json",
	"Cargo.toml",
	"pyproject.toml",
	"CLAUDE.md",
	"AGENTS.md", // CLAUDE.md is often a symlink to it
	".doit/config.yaml",
}

// ReadRepoFile reads filename from projectRoot, but only if filename is in
// AllowedFiles. Returns an error if the file is not in the allowlist or
// cannot be read.
func ReadRepoFile(projectRoot, filename string) ([]byte, error) {
	path, err := ResolveProjectRoot(projectRoot)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, fmt.Errorf("doit: open project root: %w", err)
	}
	defer root.Close()
	return ReadRootFile(root, filename)
}

// ResolveProjectRoot canonicalizes a host-configured project directory.
func ResolveProjectRoot(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("doit: find absolute project root: %w", err)
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("doit: resolve project root: %w", err)
	}
	return resolved, nil
}

// ReadRootFile reads an allowlisted repository file through a pinned root.
// The root was opened on its canonical path by the caller.
//
// Both the requested name and the name it resolves to must be on the
// allowlist, so go.mod -> .env inside the root is refused as well as
// go.mod -> /etc/passwd. The file is then opened through the pinned root
// without blocking, and must still be the regular, non-symlink file at
// the resolved path; a symlink swapped in after resolution is refused.
func ReadRootFile(root *os.Root, filename string) ([]byte, error) {
	if !slices.Contains(AllowedFiles, filename) {
		return nil, fmt.Errorf("doit: repo read: %q: not in allowlist", filename)
	}

	resolved, err := filepath.EvalSymlinks(filepath.Join(root.Name(), filepath.FromSlash(filename)))
	if err != nil {
		return nil, fmt.Errorf("doit: resolve repo file: %w", err)
	}
	rel, err := filepath.Rel(root.Name(), resolved)
	if err != nil || !filepath.IsLocal(rel) {
		return nil, fmt.Errorf("doit: repo read: %q: path escapes project root", filename)
	}
	if !slices.Contains(AllowedFiles, filepath.ToSlash(rel)) {
		return nil, fmt.Errorf("doit: repo read: %q: resolves to %q, which is not in allowlist", filename, filepath.ToSlash(rel))
	}
	return readResolved(root, rel)
}

// readResolved opens rel, a symlink-free path inside root, and returns
// its contents if it is still that regular file once open.
func readResolved(root *os.Root, rel string) ([]byte, error) {
	// O_NONBLOCK: a FIFO must not hang the caller before the type check.
	f, err := root.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("doit: repo read: %w", err)
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("doit: repo read: %w", err)
	}
	if !opened.Mode().IsRegular() {
		return nil, fmt.Errorf("doit: repo read: %q is not a regular file", filepath.ToSlash(rel))
	}
	// The open followed whatever was at rel when it ran. Check, after the
	// open, that every component is still a real directory or file and
	// that the final one is the file we hold.
	for dir := filepath.Dir(rel); dir != "."; dir = filepath.Dir(dir) {
		info, err := root.Lstat(dir)
		if err != nil {
			return nil, fmt.Errorf("doit: repo read: %w", err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("doit: repo read: %q changed while it was read", filepath.ToSlash(rel))
		}
	}
	current, err := root.Lstat(rel)
	if err != nil {
		return nil, fmt.Errorf("doit: repo read: %w", err)
	}
	if !current.Mode().IsRegular() || !os.SameFile(opened, current) {
		return nil, fmt.Errorf("doit: repo read: %q changed while it was read", filepath.ToSlash(rel))
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("doit: repo read: %w", err)
	}
	return data, nil
}

// IsGeneratedDir checks whether dir (relative to projectRoot) is listed in
// the project's .gitignore. It returns true if any gitignore pattern matches
// the directory name exactly or as a directory glob.
//
// This is intentionally simple: it handles the common case of explicit entries
// like "vendor/", "node_modules", or "dist" without full gitignore glob
// semantics.
func IsGeneratedDir(projectRoot, dir string) bool {
	data, err := ReadRepoFile(projectRoot, ".gitignore")
	if err != nil {
		return false
	}

	// Normalise the target: strip leading ./ and trailing /.
	target := strings.TrimPrefix(filepath.ToSlash(dir), "./")
	target = strings.TrimSuffix(target, "/")
	if target == "" {
		return false
	}

	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		// Normalise pattern: strip leading / and trailing /.
		pattern := strings.TrimPrefix(line, "/")
		pattern = strings.TrimSuffix(pattern, "/")
		if pattern == target {
			return true
		}
	}
	return false
}
