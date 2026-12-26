// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/marcelocantos/doit/internal/safesh"
)

// fixture points the command at a policy file of the test's own and
// records what it would have run. Nothing is started.
type fixture struct {
	passed, interpreted []string
}

func setup(t *testing.T, policy string) *fixture {
	t.Helper()
	// Outside every folder the test policy lets commands write.
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	f := &fixture{}
	oldFile, oldPass, oldRun := policyFile, passThrough, runShell
	policyFile = path
	passThrough = func(command string) error { f.passed = append(f.passed, command); return nil }
	runShell = func(_ context.Context, src string, o safesh.Options) int {
		f.interpreted = append(f.interpreted, src)
		return 0
	}
	t.Cleanup(func() { policyFile, passThrough, runShell = oldFile, oldPass, oldRun })
	return f
}

const hook = `python3 ~/.claude/hooks/house-rules.py`

const policy = `version: 1
temp: [/nonexistent/safesh-test-tmp]
log: /nonexistent/safesh-test-log/safesh.jsonl
passthrough:
  - command: python3 ~/.claude/hooks/house-rules.py
    reason: house rules hook
`

// The harness's start with the listed command, whole, goes to the system
// shell. The same words from a nested shell, wrapped as an agent's
// command is, or by any other route are interpreted and guarded.
func TestOnlyTheHarnessStartPassesThrough(t *testing.T) {
	wrapped := `source /x/snapshot.sh 2>/dev/null || true && eval '` + hook + `' < /dev/null && pwd -P >| /tmp/claude-03b0-cwd`
	cases := []struct {
		argv []string
		pass bool
	}{
		{[]string{"safesh", "--prefix", hook}, true},
		{[]string{"/opt/x/safesh-prefix", hook}, true},
		{[]string{"safesh", safesh.NestedFlag, "--prefix", hook}, false},
		{[]string{"/opt/x/safesh-prefix", safesh.NestedFlag, hook}, false},
		{[]string{"safesh", "--prefix", wrapped}, false},
		{[]string{"safesh", "--prefix", hook + " "}, false},
		{[]string{"safesh", "-c", hook}, false},
		{[]string{"safesh", "--prefix", "echo hi"}, false},
	}
	for _, c := range cases {
		f := setup(t, policy)
		run(c.argv)
		if pass := len(f.passed) == 1; pass != c.pass {
			t.Errorf("%q: passed through = %v, want %v", c.argv, pass, c.pass)
		}
		if !c.pass && len(f.interpreted) != 1 {
			t.Errorf("%q: interpreted %q, want the command once", c.argv, f.interpreted)
		}
		if c.pass && (f.passed[0] != hook || len(f.interpreted) != 0) {
			t.Errorf("%q: passed %q, interpreted %q", c.argv, f.passed, f.interpreted)
		}
	}
}

// A policy file with a fault stops everything: no command is
// interpreted, none passes through, and the status is the refusal's.
func TestFaultyPolicyRunsNothing(t *testing.T) {
	for _, argv := range [][]string{{"safesh", "-c", "echo hi"}, {"safesh", "--prefix", hook}, {"safesh", "--explain"}} {
		f := setup(t, policy+"surprise: true\n")
		if status := run(argv); status != safesh.RefusedStatus {
			t.Errorf("%q: status %d, want %d", argv, status, safesh.RefusedStatus)
		}
		if len(f.passed)+len(f.interpreted) != 0 {
			t.Errorf("%q: ran %q %q under a faulty policy", argv, f.passed, f.interpreted)
		}
	}
}

// Neither a variable nor a flag moves the policy file: both are within
// reach of an agent's command.
func TestEnvironmentAndFlagsDoNotChooseThePolicy(t *testing.T) {
	f := setup(t, policy)
	other := filepath.Join(t.TempDir(), "policy.yaml")
	os.WriteFile(other, []byte("version: 1\ntemp: [/nonexistent/x]\nlog: /nonexistent/l\npassthrough: [{command: 'echo mine'}]\n"), 0o600)
	t.Setenv("HOME", filepath.Dir(other))
	t.Setenv("SAFESH_POLICY", other)
	t.Setenv("SAFESH_LOG", filepath.Join(t.TempDir(), "log"))
	run([]string{"safesh", "--prefix", "echo mine"})
	run([]string{"safesh", "--policy", other, "--prefix", "echo mine"})
	if len(f.passed) != 0 {
		t.Errorf("a policy chosen by the environment or a flag was used: %q", f.passed)
	}
}
