// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// The second Fable read of the D2 repair (eff03fa..a53b929, 🎯T76),
// 2026-11-26. Decisions only. Each row is what the read measured, so a
// change to any of them is a deliberate one: rows that are still an
// allow, and ordinary invocations the argument gate now refuses. None is
// a decision the owner has taken. 🎯T77 is the cost of deep nesting.

func TestFableD2SecondReadRows(t *testing.T) {
	logPath := installDecisionFakes(t)
	eng := newScriptGateEngine(t, markerToolRule)
	eng.beforeScriptRun = func() { t.Fatal("an interpreter started") }
	dir := t.TempDir()
	approveFableScripts(t, eng, dir)
	// "." and source run any file as shell. These two have no shebang,
	// which is the only thing the gate recognises a script by.
	for name, mode := range map[string]os.FileMode{"payload.txt": 0o644, "noshebang.sh": 0o755} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("marker-tool\n"), mode); err != nil {
			t.Fatal(err)
		}
	}

	rows := []struct{ group, cmd, decision, rule string }{
		// A file with no shell shebang is not a script to the gate, so
		// sourcing or running it through the wrapper is an allow. Bare,
		// these escalate.
		{"no-shebang", ". ./payload.txt", "escalate", ""},
		{"no-shebang", "bash wrap.sh . ./payload.txt", "allow", "script-hash-approved"},
		{"no-shebang", "bash wrap.sh source payload.txt", "allow", "script-hash-approved"},
		{"no-shebang", "bash wrap.sh ./noshebang.sh", "allow", "script-hash-approved"},
		{"no-shebang", "bash wrap.sh sh noshebang.sh", "escalate", "script-hash-pending"},

		// One argument's text gets permanent L1 only, not the script
		// gate, so eval text that names an unapproved script is an allow.
		{"eval-text", "bash wrap.sh eval 'bash never-approved.sh'", "allow", "script-hash-approved"},
		{"eval-text", "bash eval1.sh 'bash never-approved.sh'", "allow", "script-hash-approved"},
		{"eval-text", "bash eval1.sh '. ./never-approved.sh'", "allow", "script-hash-approved"},
		{"eval-text", "bash wrap.sh sh -c 'bash never-approved.sh'", "deny", "script-hash-error"},

		// L1 reports one deny. When that one is an unknown-word deny it
		// is dropped, and a literal deny later in the same text is never
		// seen. A literal protected path in the same rm still denies.
		{"masked", "rm -rf $A; rm -rf /", "deny", "deny-rm-catastrophic"},
		{"masked", "bash eval1.sh 'rm -rf $A; rm -rf /'", "allow", "script-hash-approved"},
		{"masked", "bash eval1.sh '$X; marker-tool'", "allow", "script-hash-approved"},
		{"masked", "bash eval1.sh 'rm -rf /*'", "allow", "script-hash-approved"},
		{"masked", "bash eval1.sh 'rm -rf ~'", "allow", "script-hash-approved"},
		{"masked", "bash eval1.sh 'rm -rf $HOME /'", "deny", "deny-rm-catastrophic"},
		{"masked", "bash eval1.sh 'echo $A; rm -rf /'", "deny", "deny-rm-catastrophic"},

		// An interpreter the gate does not know is an ordinary program.
		{"other-shell", "dash never-approved.sh", "escalate", ""},
		{"other-shell", "bash wrap.sh dash never-approved.sh", "allow", "script-hash-approved"},

		// Refused now, and not a command: a shell's name as an argument
		// of an echo-only script, and a script path passed as data
		// (🎯T69's class). None of the denies is bypassable.
		{"shell-word", "bash echo.sh sh", "deny", "deny-rm-catastrophic"},
		{"shell-word", "bash echo.sh bash", "deny", "deny-rm-catastrophic"},
		{"shell-word", "bash echo.sh --shell bash --verbose", "deny", "deny-rm-catastrophic"},
		{"shell-word", "bash echo.sh zsh out", "deny", "script-hash-error"},
		{"shell-word", "bash echo.sh install bash zsh", "deny", "script-hash-error"},
		{"shell-word", "bash echo.sh ./never-approved.sh", "escalate", "script-hash-pending"},
		{"shell-word", "bash echo.sh ./wrap.sh", "allow", "script-hash-approved"},
		{"shell-word", "bash echo.sh 'use bash -c here'", "allow", "script-hash-approved"},
	}
	for _, r := range rows {
		ev := eng.Evaluate(context.Background(), Request{Command: r.cmd, Cwd: dir})
		if ev.Decision != r.decision || ev.RuleID != r.rule {
			t.Errorf("%s %s: got %s %s (%s); want %s %s", r.group, r.cmd, ev.Decision, ev.RuleID, ev.Reason, r.decision, r.rule)
		}
		if ev.Decision == "deny" && ev.Bypassable {
			t.Errorf("%s %s: deny is bypassable", r.group, r.cmd)
		}
	}
	if data, err := os.ReadFile(logPath); err == nil {
		t.Fatalf("a classified command ran:\n%s", data)
	} else if !os.IsNotExist(err) {
		t.Fatal(err)
	}
}
