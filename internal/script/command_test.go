// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package script

import (
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCommandRunsBodyWithPathAsDollarZero(t *testing.T) {
	dir := t.TempDir()
	body := "#!/usr/bin/env bash\necho hi\n"
	writeScript(t, dir, "run.sh", body, 0o755)
	for _, tc := range []struct {
		command string
		want    []string
	}{
		{"bash -x run.sh a", []string{"bash", "-x", "-c", body, "run.sh", "a"}},
		{"/bin/sh ./run.sh", []string{"/bin/sh", "-c", body, "./run.sh"}},
		// #!/usr/bin/env bash runs bash, resolved by doit to a root-owned
		// program, not by env in the child's environment.
		{"./run.sh 'a b'", []string{"bash", "-c", body, "./run.sh", "a b"}},
	} {
		inv, err := Detect(tc.command, dir)
		if err != nil || inv == nil {
			t.Fatalf("%s: Detect: %v %v", tc.command, inv, err)
		}
		argv, err := inv.Command([]byte(body))
		if err != nil || !slices.Equal(argv, tc.want) {
			t.Errorf("%s: argv %q, %v; want %q", tc.command, argv, err, tc.want)
		}
	}
}

// Options that consume the next word or change where commands come from
// would make the token after them something other than the script.
func TestDetectRefusesUnsupportedInterpreterOptions(t *testing.T) {
	dir := t.TempDir()
	writeScript(t, dir, "run.sh", "echo hi\n", 0o644)
	writeScript(t, dir, "errexit", "echo hi\n", 0o644)
	for _, command := range []string{
		"bash -c run.sh",
		"bash -o errexit run.sh",
		"bash -O extglob run.sh",
		"bash -s run.sh",
		"bash -i run.sh",
		"bash -xc run.sh",
		"bash --norc run.sh",
		"bash -- run.sh",
	} {
		if inv, err := Detect(command, dir); err == nil {
			t.Errorf("%s: accepted as %+v", command, inv)
		}
	}
}

// -l and -k change what the interpreter does and take no argument, so
// the old check accepted them and one approval of the bytes covered
// them. Only -e -u -x -v -n are flags that do not.
func TestDetectAllowsOnlyErrexitNounsetTraceVerboseNoexec(t *testing.T) {
	dir := t.TempDir()
	writeScript(t, dir, "run.sh", "echo hi\n", 0o644)
	for _, command := range []string{
		"bash -l run.sh",
		"bash -k run.sh",
		"bash -a run.sh",
		"bash -el run.sh",
		"zsh -f run.sh",
		"zsh -y run.sh",
		"sh -h run.sh",
	} {
		if inv, err := Detect(command, dir); err == nil {
			t.Errorf("%s: accepted as %+v", command, inv)
		}
	}
	for _, command := range []string{
		"bash -x run.sh",
		"bash -eux run.sh",
		"bash -e -u -x -v -n run.sh",
		"sh -vn run.sh",
	} {
		inv, err := Detect(command, dir)
		if err != nil || inv == nil {
			t.Errorf("%s: %v", command, err)
		}
	}
}

func TestShebangForms(t *testing.T) {
	for _, tc := range []struct {
		line    string
		argv    []string
		shell   bool
		wantErr bool
	}{
		{"#!/bin/bash", []string{"/bin/bash"}, true, false},
		{"#!/bin/sh -eu", []string{"/bin/sh", "-eu"}, true, false},
		{"#! /bin/zsh -f", nil, true, true},
		{"#!/bin/sh -euxvn", []string{"/bin/sh", "-euxvn"}, true, false},
		{"#!/usr/bin/env sh", []string{"/usr/bin/env", "sh"}, true, false},
		{"#!/usr/bin/env -S bash -e", nil, true, true},
		{"#!/usr/bin/env bash -e", nil, true, true},
		{"#!/bin/bash -o pipefail", nil, true, true},
		{"#!/bin/sh /etc/profile", nil, true, true},
		{"#!/usr/bin/env python3", nil, false, false},
		{"#!/usr/bin/python3", nil, false, false},
		{"echo no shebang", nil, false, false},
	} {
		argv, shell, err := parseShebang([]byte(tc.line + "\necho\n"))
		if shell != tc.shell || (err != nil) != tc.wantErr || !slices.Equal(argv, tc.argv) {
			t.Errorf("%q: argv %q shell %v err %v", tc.line, argv, shell, err)
		}
	}
}

func TestCheckRunnable(t *testing.T) {
	for name, body := range map[string]string{
		"BASH_SOURCE": "cd \"$(dirname \"${BASH_SOURCE[0]}\")\"\n",
		"NUL":         "echo a\x00b\n",
		"too large":   strings.Repeat("#", MaxBytes+1),
		"end options": "--",
		"lone dash":   "-",
		"option":      "-e",
		"plus option": "+x",
		"dash line":   "-e\necho hi\n",
	} {
		if err := CheckRunnable([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for _, body := range []string{"", " --\n", "#!/bin/sh\n-e\n", "echo -e hi\n"} {
		if err := CheckRunnable([]byte(body)); err != nil {
			t.Errorf("%q was refused: %v", body, err)
		}
	}
	if err := CheckRunnable([]byte(strings.Repeat("#", MaxBytes))); err != nil {
		t.Errorf("a script of exactly MaxBytes was refused: %v", err)
	}
}

// A FIFO swapped in at the script path must not hang the gate.
func TestReadRefusesFIFOWithoutBlocking(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no FIFOs")
	}
	path := filepath.Join(t.TempDir(), "run.sh")
	if err := mkfifo(path); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := Read(path)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("want a non-regular-file error, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reading a FIFO blocked")
	}
}
