// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marcelocantos/doit/internal/audit"
	"github.com/marcelocantos/doit/internal/policy"
	"github.com/marcelocantos/doit/internal/script"
	"github.com/marcelocantos/doit/internal/testexec"
)

// newEngineOnAuditLog builds an engine whose audit log is at auditPath,
// prepared by the caller before construction, with an L3 that allows.
func newEngineOnAuditLog(t *testing.T, auditPath, auditExtra string) *Engine {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(
		"tiers:\n  read: true\n  build: true\n  write: true\n  dangerous: true\n"+
			"audit:\n  path: "+auditPath+"\n"+auditExtra+
			"policy:\n  level1_enabled: true\n  level2_enabled: false\n  level3_enabled: false\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	eng, err := New(Options{ConfigPath: cfgPath, RunCommand: testexec.New(t).Run})
	if err != nil {
		t.Fatalf("an unusable audit log stopped the engine from being built: %v", err)
	}
	t.Cleanup(eng.Close)
	eng.policyL3 = policy.NewLevel3(&mockSessionPrompter{})
	eng.tokenStore = policy.NewTokenStore(5 * time.Minute)
	eng.scriptStore = script.NewStore(filepath.Join(t.TempDir(), "approvals.yaml"))
	return eng
}

func touchCommand(marker string) string { return "touch " + marker }

func assertNotRun(t *testing.T, res *Result, marker string) {
	t.Helper()
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("the command ran without an audit record: %+v", res)
	}
	if res.ExitCode == 0 || !strings.Contains(res.Stderr, "audit log") || !strings.Contains(res.Stderr, "not run") {
		t.Fatalf("refusal does not say the audit log stopped it: exit=%d stderr=%q", res.ExitCode, res.Stderr)
	}
}

func auditEntries(t *testing.T, path string) []audit.Entry {
	t.Helper()
	entries, err := audit.Tail(path, 1000)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

// 🎯T54: an engine whose audit log cannot be extended at construction
// does not run commands, and runs them again once the log is usable,
// without a restart.
func TestUnusableAuditLogRefusesBeforeRunning(t *testing.T) {
	for name, breakLog := range map[string]func(path string) error{
		"directory at path":  func(path string) error { return os.Mkdir(path, 0o700) },
		"invalid last entry": func(path string) error { return os.WriteFile(path, []byte("{\"seq\":1}\n"), 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
			if err := breakLog(auditPath); err != nil {
				t.Fatal(err)
			}
			eng := newEngineOnAuditLog(t, auditPath, "")
			marker := filepath.Join(t.TempDir(), "marker")
			res := eng.Execute(context.Background(), Request{Command: touchCommand(marker), Cwd: t.TempDir()})
			assertNotRun(t, res, marker)

			// Repair: move the bad log aside. The same engine now runs and
			// records the command.
			if err := os.Rename(auditPath, auditPath+".bad"); err != nil {
				t.Fatal(err)
			}
			fake := testexec.New(t).Expect(testexec.Sh(touchCommand(marker))...)
			eng.runCommandFn = fake.Run
			res = eng.Execute(context.Background(), Request{Command: touchCommand(marker), Cwd: t.TempDir()})
			if len(fake.Calls()) != 1 || res.ExitCode != 0 {
				t.Fatalf("after repair: exit=%d stderr=%q starts=%q", res.ExitCode, res.Stderr, fake.Calls())
			}
			if entries := auditEntries(t, auditPath); len(entries) != 1 || entries[0].Pipeline != touchCommand(marker) {
				t.Fatalf("after repair the command was not recorded: %+v", entries)
			}
		})
	}
}

// A log truncated under a running engine stops the next command before
// it runs, for plain commands and for approved scripts.
func TestTamperedAuditLogRefusesBeforeRunning(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	eng := newEngineOnAuditLog(t, auditPath, "")
	eng.runCommandFn = testexec.New(t).Expect(testexec.Sh("printf first")...).Run
	if res := eng.Execute(context.Background(), Request{Command: "printf first", Cwd: t.TempDir()}); res.ExitCode != 0 {
		t.Fatalf("fixture: %+v", res)
	}
	if err := os.Truncate(auditPath, 0); err != nil {
		t.Fatal(err)
	}

	marker := filepath.Join(t.TempDir(), "marker")
	// From here nothing may start.
	eng.runCommandFn = testexec.New(t).Run
	assertNotRun(t, eng.Execute(context.Background(), Request{Command: touchCommand(marker), Cwd: t.TempDir()}), marker)

	dir := t.TempDir()
	body := []byte("#!/bin/sh\ntouch " + marker + "\n")
	path := writeShellScript(t, dir, "run.sh", string(body))
	approveScriptBytes(t, eng, body, path)
	assertNotRun(t, eng.Execute(context.Background(), Request{Command: "sh run.sh", Cwd: dir}), marker)
}

// A torn final line left by a crash is repaired and recorded; it does not
// switch auditing off.
func TestTornAuditTailDoesNotStopAuditing(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := audit.NewLogger(auditPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Log("before-crash", nil, nil, 0, "", 0, "", false, nil); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(auditPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"seq":2,"pipeline":"rm -rf bu`); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	eng := newEngineOnAuditLog(t, auditPath, "")
	eng.runCommandFn = testexec.New(t).Prints("after", testexec.Sh("printf after")...).Run
	res := eng.Execute(context.Background(), Request{Command: "printf after", Cwd: t.TempDir()})
	if res.ExitCode != 0 || res.Stdout != "after" {
		t.Fatalf("command after a torn tail: %+v", res)
	}
	if err := audit.Verify(auditPath); err != nil {
		t.Fatal(err)
	}
	entries := auditEntries(t, auditPath)
	if len(entries) != 3 || entries[1].Pipeline != "<audit-torn-tail>" || entries[2].Pipeline != "printf after" {
		t.Fatalf("want the entry, a torn-tail record, then the command: %+v", entries)
	}
}

// A command that breaks its own record while it runs: the command ran and
// succeeded, so its exit code stays 0, and the result says the record is
// missing.
func TestRecordFailureAfterRunKeepsExitCode(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	eng := newEngineOnAuditLog(t, auditPath, "")
	move := "mv " + auditPath + " " + auditPath + ".moved"
	eng.runCommandFn = testexec.New(t).
		Expect(testexec.Sh("printf first")...).
		Do(func(*exec.Cmd) error { return os.Rename(auditPath, auditPath+".moved") }, testexec.Sh(move)...).
		Run
	if res := eng.Execute(context.Background(), Request{Command: "printf first", Cwd: t.TempDir()}); res.ExitCode != 0 {
		t.Fatalf("fixture: %+v", res)
	}
	res := eng.Execute(context.Background(), Request{Command: move, Cwd: t.TempDir()})
	if res.ExitCode != 0 {
		t.Fatalf("a command that succeeded reported exit %d: %q", res.ExitCode, res.Stderr)
	}
	if !strings.Contains(res.Stderr, "audit log") || !strings.Contains(res.Stderr, "ran") {
		t.Fatalf("missing record not reported: %q", res.Stderr)
	}
}

// A log at its size limit rotates; the next command runs and is recorded,
// rather than running unrecorded and reporting exit 2.
func TestFullAuditLogRotates(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	l, err := audit.NewLogger(auditPath, 0)
	if err != nil {
		t.Fatal(err)
	}
	filler := strings.Repeat("f", 64*1024)
	for range 17 { // just over 1 MiB
		if _, err := l.Log(filler, nil, nil, 0, "", 0, "", false, nil); err != nil {
			t.Fatal(err)
		}
	}
	eng := newEngineOnAuditLog(t, auditPath, "  max_size_mb: 1\n")
	eng.runCommandFn = testexec.New(t).Prints("ok", testexec.Sh("printf ok")...).Run
	res := eng.Execute(context.Background(), Request{Command: "printf ok", Cwd: t.TempDir()})
	if res.ExitCode != 0 || res.Stdout != "ok" || strings.Contains(res.Stderr, "audit") {
		t.Fatalf("command on a full log: exit=%d stdout=%q stderr=%q", res.ExitCode, res.Stdout, res.Stderr)
	}
	entries := auditEntries(t, auditPath)
	if len(entries) != 2 || entries[0].Pipeline != "<audit-rotate>" || entries[1].Pipeline != "printf ok" {
		t.Fatalf("want a rotation record then the command: %+v", entries)
	}
	if err := audit.Verify(auditPath); err != nil {
		t.Fatal(err)
	}
}
