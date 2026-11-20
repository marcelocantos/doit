// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package script

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// 🎯T58: a gated script runs without a shell between the command line and
// its arguments, so the gate must hand over exactly what sh would, or
// refuse. Silently passing ~/out, *.txt or "$HOME" as literal text is the
// one outcome that is not acceptable.

// printArgs is a script that prints each argument in angle brackets.
const printArgs = "for a in \"$@\"; do printf '<%s>' \"$a\"; done\n"

// runThroughShell runs command the way doit runs any command it does not
// gate: sh -c.
func runThroughShell(t *testing.T, dir, command string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sh", "-c", command)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("sh -c %q: %v", command, err)
	}
	return string(out)
}

// runThroughGate runs command the way the script gate does.
func runThroughGate(t *testing.T, dir, command string) string {
	t.Helper()
	inv, err := Detect(command, dir)
	if err != nil || inv == nil {
		t.Fatalf("Detect(%q) = %+v, %v", command, inv, err)
	}
	argv, err := inv.Command([]byte(printArgs))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%q: %v", argv, err)
	}
	return string(out)
}

// Every argument form the gate accepts reaches the script exactly as sh
// would pass it.
func TestScriptArgsMatchShell(t *testing.T) {
	dir := t.TempDir()
	writeScript(t, dir, "args.sh", printArgs, 0o644)
	writeScript(t, dir, "fa", "", 0o644) // something a glob would match
	for _, args := range []string{
		`a b c`,
		`'a b' c`,
		`"a b" c`,
		`"" b`,
		`''`,
		`a "" ''`,
		`"a\"b"`,
		`"a\\b"`,
		`"a\$b"`,
		"\"a\\`b\"",
		`"a\nb"`,
		`a\ b`,
		`'a"b'`,
		`a'b'c`,
		`"a"'b'c`,
		`\~ \* \? \[ \{ \#`,
		`'*.txt' "f?" '[ab]' "{a,b}" '#x'`,
		`"~/x" '~'`,
		`--flag=value a=~/x a:~/x x~ a#b x}`,
		"\"line1\nline2\"",
		"a\\\nb",
		"\"a\\\nb\"",
		"a\tb",
		`- -- !x`,
	} {
		command := "sh args.sh " + args
		if got, want := runThroughGate(t, dir, command), runThroughShell(t, dir, command); got != want {
			t.Errorf("%s:\n gate  %s\n shell %s", command, got, want)
		}
	}
}

// Words the shell would expand are refused before approval, with the word
// and what to do instead.
func TestDetectRefusesShellExpansion(t *testing.T) {
	dir := t.TempDir()
	writeScript(t, dir, "deploy.sh", printArgs, 0o644)
	for _, tc := range []struct{ args, word string }{
		{`~/out`, `~/out`},
		{`~`, `~`},
		{`*.txt`, `*.txt`},
		{`file?.txt`, `file?.txt`},
		{`[ab].txt`, `[ab].txt`},
		{`{a,b}`, `{a,b}`},
		{`"$HOME"`, `$HOME`},
		{`"${HOME}/x"`, `${HOME}/x`},
		{`"$(id)"`, `$(id)`},
		{"\"`id`\"", "`id`"},
		{`#comment`, `#comment`},
		{`ok ~/out *.txt "$HOME"`, `~/out`},
	} {
		command := "bash deploy.sh " + tc.args
		inv, err := Detect(command, dir)
		if err == nil {
			t.Errorf("%s: accepted, would pass %q", command, inv.Args)
			continue
		}
		msg := err.Error()
		if !strings.Contains(msg, tc.word) || !strings.Contains(msg, "quote") {
			t.Errorf("%s: refusal %q does not name %q and say how to pass it", command, msg, tc.word)
		}
	}
	// The script path and the interpreter are words too.
	for _, command := range []string{"bash ~/deploy.sh", "bash ./*.sh", "~/bin/bash deploy.sh"} {
		if _, err := Detect(command, dir); err == nil || !strings.Contains(err.Error(), "quote") {
			t.Errorf("%s: %v", command, err)
		}
	}
}

// Commands that are not script invocations are not refused: they go to
// policy and run through sh, which expands them.
func TestExpansionOutsideScriptsFallsThrough(t *testing.T) {
	dir := t.TempDir()
	for _, command := range []string{"ls ~/out *.txt", "echo \"$HOME\"", "printf '%s' {a,b}"} {
		if inv, err := Detect(command, dir); inv != nil || err != nil {
			t.Errorf("%s: %+v, %v", command, inv, err)
		}
	}
}

// An unquoted newline separates commands; the rest of the line is not
// more arguments to the script.
func TestNewlineIsACommandSeparator(t *testing.T) {
	dir := t.TempDir()
	writeScript(t, dir, "run.sh", printArgs, 0o644)
	if inv, err := Detect("sh run.sh a\ntouch marker", dir); inv != nil || err != nil {
		t.Fatalf("a second command was taken for arguments: %+v, %v", inv, err)
	}
}

// bash -c is inline code, not a script file. The refusal says what to
// send instead.
func TestInlineCodeRefusalSaysWhatToDo(t *testing.T) {
	dir := t.TempDir()
	for _, command := range []string{"bash -c 'echo hi'", "sh -c 'echo hi'", "bash -xc 'echo hi'", "zsh -c 'echo hi'"} {
		_, err := Detect(command, dir)
		if err == nil || !strings.Contains(err.Error(), "send the inner command") {
			t.Errorf("%s: %v", command, err)
		}
	}
}
