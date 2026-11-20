// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package script

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Cases from the review: globs that match nothing, spaces, newlines,
// "--", and option-like names. Accepted words must be the argv that runs.
// Words the shell would expand must be refused, not passed literally.
func TestReviewArgumentEdges(t *testing.T) {
	dir := t.TempDir()
	writeScript(t, dir, "deploy.sh", printArgs, 0o644)
	if err := os.WriteFile(dir+"/a.txt", []byte("a"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dir+"/-n", []byte("n"), 0o644); err != nil {
		t.Fatal(err)
	}

	accepted := []string{
		`'a b' "c d"`,
		"\"line1\nline2\"",
		`'*.nomatch'`,
		`'*.txt'`,
		`-- -n --file --`,
		`'-n' './-n'`,
		`''`,
	}
	for _, args := range accepted {
		command := "sh deploy.sh " + args
		inv, err := Detect(command, dir)
		if err != nil || inv == nil {
			t.Fatalf("Detect(%q) = %+v, %v", command, inv, err)
		}
		got := runThroughGate(t, dir, command)
		want := runThroughShell(t, dir, command)
		if got != want {
			t.Errorf("%s:\n gate  %q\n shell %q\n approved %q", command, got, want, inv.Args)
		}
		if strings.Join(inv.Args, "\x00") != strings.Join(argvTail(t, dir, command), "\x00") {
			t.Errorf("approved %q is not the argv tail %q", inv.Args, argvTail(t, dir, command))
		}
	}

	refused := []string{
		`*.nomatch`,
		`*.txt`,
		`~/out`,
		`"$HOME"`,
		`{a,b}`,
		`#not-an-arg`,
	}
	for _, args := range refused {
		command := "bash deploy.sh " + args
		inv, err := Detect(command, dir)
		if err == nil {
			t.Errorf("%s was accepted and would pass %q", command, inv.Args)
			continue
		}
		if inv != nil {
			t.Errorf("%s: invocation and error", command)
		}
		if !strings.Contains(err.Error(), "quote") {
			t.Errorf("%s: %v", command, err)
		}
	}

	// Unquoted parameter expansion is not a gated script. It must not be
	// passed through as the literal "$HOME" either: Detect declines it.
	if inv, err := Detect("bash deploy.sh $HOME", dir); inv != nil || err != nil {
		t.Fatalf("unquoted $HOME: %+v %v", inv, err)
	}
}

// argvTail is the argument vector the gate would execute, after -c, body, $0.
func argvTail(t *testing.T, dir, command string) []string {
	t.Helper()
	inv, err := Detect(command, dir)
	if err != nil || inv == nil {
		t.Fatal(err)
	}
	argv, err := inv.Command([]byte(printArgs))
	if err != nil {
		t.Fatal(err)
	}
	// <interpreter> [flags...] -c body $0 args...
	for i, a := range argv {
		if a == "-c" && i+2 < len(argv) {
			return argv[i+3:]
		}
	}
	t.Fatalf("no -c in %q", argv)
	return nil
}

func TestReviewShellExpandsUngatedDollar(t *testing.T) {
	dir := t.TempDir()
	writeScript(t, dir, "deploy.sh", printArgs, 0o644)
	cmd := exec.Command("sh", "-c", "sh deploy.sh $HOME")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "HOME=/tmp/review-home")
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if string(out) == "</tmp/review-home>" || strings.Contains(string(out), "$HOME") {
		// The shell expanded it. The gate did not see the command.
		if !strings.Contains(string(out), "/tmp/review-home") {
			t.Fatalf("shell output %q", out)
		}
		if strings.Contains(string(out), "$HOME") {
			t.Fatalf("shell left $HOME literal: %q", out)
		}
		return
	}
	t.Fatalf("output %q", out)
}
