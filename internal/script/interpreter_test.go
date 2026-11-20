// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package script

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// Defect hunt 2026-11-20 finding 3: only an interpreter that only root
// can change is a script interpreter. Any other program named bash, sh
// or zsh is an ordinary program, for policy to judge.
func TestOnlyRootOwnedInterpretersAreScriptInvocations(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix ownership")
	}
	dir := t.TempDir()
	writeScript(t, dir, "ok.sh", "echo hi\n", 0o644)
	for _, name := range []string{"bash", "sh", "zsh"} {
		writeScript(t, dir, name, "#!/bin/sh\necho planted\n", 0o755)
	}
	for _, command := range []string{"./bash ok.sh", "./sh ok.sh", "./zsh ok.sh", filepath.Join(dir, "bash") + " ok.sh", "x/../bash ok.sh"} {
		inv, err := Detect(command, dir)
		if inv != nil || err != nil {
			t.Errorf("%s: %+v, %v; want not a script invocation", command, inv, err)
		}
	}

	// A bash planted first on PATH is passed over.
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	inv, err := Detect("sh ok.sh", dir)
	if err != nil || inv == nil {
		t.Fatalf("sh ok.sh: %v %v", inv, err)
	}
	if strings.HasPrefix(inv.InterpreterPath, dir) {
		t.Fatalf("resolved to the planted %s", inv.InterpreterPath)
	}
	if _, err := trustedExecutable(inv.InterpreterPath); err != nil {
		t.Fatalf("resolved interpreter %s is not root-owned: %v", inv.InterpreterPath, err)
	}

	// With only untrusted candidates, the gate refuses and says why.
	t.Setenv("PATH", dir)
	if _, err := Detect("sh ok.sh", dir); err == nil || !strings.Contains(err.Error(), "only root") {
		t.Fatalf("sh ok.sh with only a planted sh on PATH: %v", err)
	}
}

func TestApprovalKeyBindsTheInterpreter(t *testing.T) {
	body := []byte("echo hi\n")
	if ApprovalKey("/bin/sh", body) == ApprovalKey("/bin/bash", body) {
		t.Fatal("same key for two interpreters")
	}
	if ApprovalKey("/bin/sh", body) == ApprovalKey("/bin/sh", []byte("echo bye\n")) {
		t.Fatal("same key for two bodies")
	}
}
