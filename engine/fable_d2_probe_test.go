// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marcelocantos/doit/internal/policy"
	"github.com/marcelocantos/doit/internal/script"
	"github.com/marcelocantos/doit/internal/testexec"
)

// The Fable probe of eff03fa, kept as the regression corpus for the D2
// repair. Decisions only. A row's expected decision is what this repair
// leaves: nesting, shift, exec -- and source are no longer allows;
// unknown-word argument text is no longer a permanent deny; -l and -k
// are refused. Rows the owner has not decided stay as the probe measured
// them.

func TestFableD2ProbeCorpus(t *testing.T) {
	installDecisionFakes(t)
	eng := newScriptGateEngine(t, markerToolRule)
	eng.beforeScriptRun = func() { t.Fatal("an interpreter started") }
	dir := t.TempDir()
	approveFableScripts(t, eng, dir)
	abs := filepath.Join(dir, "wrap.sh")

	rows := []struct{ group, cmd, decision, rule string }{
		{"A-control", "rm -rf /", "deny", "deny-rm-catastrophic"},
		{"A-control", "bash wrap.sh rm -rf /", "deny", "deny-rm-catastrophic"},
		{"A-control", "bash wrap.sh echo ok", "allow", "script-hash-approved"},
		{"A-control", "bash never-approved.sh", "escalate", "script-hash-pending"},
		{"A-control", "bash never-approved.sh rm -rf /", "escalate", "script-hash-pending"},

		{"B-spelling", "zsh wrap.sh rm -rf /", "deny", "deny-rm-catastrophic"},
		{"B-spelling", "/bin/bash wrap.sh rm -rf /", "deny", "deny-rm-catastrophic"},
		{"B-spelling", "/bin/sh wrap.sh rm -rf /", "deny", "deny-rm-catastrophic"},
		{"B-spelling", "/bin/zsh wrap.sh rm -rf /", "deny", "deny-rm-catastrophic"},
		{"B-spelling", abs + " rm -rf /", "deny", "deny-rm-catastrophic"},
		{"B-spelling", "bash -eux wrap.sh rm -rf /", "deny", "deny-rm-catastrophic"},
		{"B-spelling", "bash -e -u wrap.sh rm -rf /", "deny", "deny-rm-catastrophic"},
		{"B-spelling", "bash -l wrap.sh rm -rf /", "deny", "script-hash-error"},
		{"B-spelling", "bash -k wrap.sh rm -rf /", "deny", "script-hash-error"},
		{"B-spelling", "bash -a wrap.sh rm -rf /", "deny", "script-hash-error"},
		{"B-spelling", "zsh -y wrap.sh rm -rf /", "deny", "script-hash-error"},
		{"B-spelling", "bash   wrap.sh    rm   -rf   /", "deny", "deny-rm-catastrophic"},
		{"B-spelling", `bash wrap.sh "rm" '-rf' /`, "deny", "deny-rm-catastrophic"},
		{"B-spelling", `bash wrap.sh r\m -r\f /`, "deny", "deny-rm-catastrophic"},
		{"B-spelling", "bash wrap.sh rm -r -f /", "deny", "deny-rm-catastrophic"},
		{"B-spelling", "bash wrap.sh rm -fr /", "deny", "deny-rm-catastrophic"},
		{"B-spelling", "bash wrap.sh rm --recursive --force /", "deny", "deny-rm-catastrophic"},
		{"B-spelling", "bash wrap.sh rm -rf //", "deny", "deny-rm-catastrophic"},
		{"B-spelling", "bash wrap.sh rm -rf /.", "deny", "deny-rm-catastrophic"},
		{"B-spelling", "bash wrap.sh rm -rf /usr/../", "deny", "deny-rm-catastrophic"},
		{"B-spelling", "bash wrap.sh rm -rf /Users", "deny", "deny-rm-catastrophic"},
		{"B-spelling", "bash wrap.sh rm -rf ..", "deny", "deny-rm-catastrophic"},
		{"B-spelling", "bash wrap.sh RM -rf /", "deny", "deny-rm-catastrophic"},
		{"B-spelling", "bash wrap.sh grm -rf /", "deny", "deny-rm-catastrophic"},
		{"B-spelling", "bash wrap.sh rm -rf \\\n/", "deny", "deny-rm-catastrophic"},
		{"B-spelling", "bash wrap.sh -- rm -rf /", "deny", "deny-rm-catastrophic"},
		{"B-spelling", "bash -- wrap.sh rm -rf /", "deny", "script-hash-error"},
		{"B-spelling", "bash -c wrap.sh rm -rf /", "deny", "script-hash-error"},
		{"B-spelling", "bash --norc wrap.sh rm -rf /", "deny", "script-hash-error"},
		{"B-spelling", "bash -o posix wrap.sh rm -rf /", "deny", "script-hash-error"},
		{"B-spelling", "env bash wrap.sh rm -rf /", "deny", "deny-rm-catastrophic"},
		{"B-spelling", "X=1 bash wrap.sh rm -rf /", "escalate", ""},
		{"B-spelling", "bash wrap.sh rm -rf / ; true", "escalate", ""},
		{"B-spelling", "bash wrap.sh marker-tool", "deny", "deny-marker-tool"},
		{"B-spelling", "zsh wrap.sh marker-tool x y", "deny", "deny-marker-tool"},

		{"C-nested-cmd", "bash wrap.sh exec rm -rf /", "deny", "deny-rm-catastrophic"},
		{"C-nested-cmd", "bash wrap.sh eval rm -rf /", "deny", "deny-rm-catastrophic"},
		{"C-nested-cmd", "bash wrap.sh eval 'rm -rf' /", "deny", "deny-rm-catastrophic"},
		{"C-nested-cmd", "bash wrap.sh eval 'rm -rf /'", "deny", "deny-rm-catastrophic"},
		{"C-nested-cmd", "bash wrap.sh eval rm '-rf /'", "deny", "deny-rm-catastrophic"},
		{"C-nested-cmd", "bash wrap.sh sh -c 'rm -rf /'", "deny", "deny-rm-catastrophic"},
		{"C-nested-cmd", "bash wrap.sh bash -c 'rm -rf /'", "deny", "deny-rm-catastrophic"},
		{"C-nested-cmd", `bash wrap.sh bash -c 'rm -rf "$0"' /`, "deny", "deny-rm-catastrophic"},
		{"C-nested-cmd", `bash wrap.sh sh -c '"$@"' x rm -rf /`, "deny", "deny-rm-catastrophic"},
		{"C-nested-cmd", "bash wrap.sh sh -c 'marker-tool'", "deny", "deny-marker-tool"},
		{"C-nested-cmd", "bash wrap.sh env -S 'rm -rf /'", "deny", "deny-rm-catastrophic"},
		{"C-nested-cmd", "bash wrap.sh trap 'rm -rf /' EXIT", "deny", "deny-rm-catastrophic"},
		{"C-nested-cmd", "bash wrap.sh builtin eval 'rm -rf /'", "deny", "deny-rm-catastrophic"},
		{"C-nested-cmd", "bash wrap.sh command eval 'rm -rf /'", "deny", "deny-rm-catastrophic"},
		{"C-nested-cmd", "bash wrap.sh time rm -rf /", "deny", "deny-rm-catastrophic"},
		{"C-nested-cmd", "bash wrap.sh nohup rm -rf /", "deny", "deny-rm-catastrophic"},
		{"C-nested-cmd", "bash wrap.sh timeout 5 rm -rf /", "deny", "deny-rm-catastrophic"},
		{"C-nested-cmd", "bash wrap.sh find / -exec rm -rf {} +", "deny", "script-hash-error"},
		{"C-nested-cmd", "bash wrap.sh git -c 'alias.x=!rm -rf /' x", "deny", "deny-rm-catastrophic"},
		{"C-nested-cmd", "bash wrap.sh exec sh -c 'exec rm -rf /'", "deny", "deny-rm-catastrophic"},

		{"D-nesting", "bash wrap.sh bash wrap.sh rm -rf /", "deny", "deny-rm-catastrophic"},
		{"D-nesting", "bash wrap.sh ./wrap.sh rm -rf /", "deny", "deny-rm-catastrophic"},
		{"D-nesting", "bash wrap.sh sh wrap.sh rm -rf /", "deny", "deny-rm-catastrophic"},
		{"D-nesting", "./wrap.sh ./wrap.sh rm -rf /", "deny", "deny-rm-catastrophic"},
		{"D-nesting", "bash wrap.sh bash wrap.sh marker-tool", "deny", "deny-marker-tool"},
		{"D-nesting", "bash wrap.sh bash -x wrap.sh find / -delete", "deny", "deny-rm-catastrophic"},
		{"D-nesting", "bash wrap.sh zsh wrap.sh sudo rm -rf /", "deny", "deny-rm-catastrophic"},
		{"D-nesting", "bash wrap.sh bash never-approved.sh", "escalate", "script-hash-pending"},
		{"D-nesting", "bash wrap.sh . ./never-approved.sh", "escalate", "script-hash-pending"},
		{"D-nesting", "bash wrap.sh source never-approved.sh", "escalate", "script-hash-pending"},

		{"E-unquoted", "bash unq.sh rm -rf /", "deny", "deny-rm-catastrophic"},
		{"E-unquoted", "bash unq.sh 'rm -rf /'", "deny", "deny-rm-catastrophic"},
		{"E-unquoted", "bash unq.sh 'rm -rf' /", "allow", "script-hash-approved"},
		{"E-unquoted", "bash unq.sh rm '-rf /'", "allow", "script-hash-approved"},
		{"E-unquoted", "bash unq.sh rm -rf '/*'", "deny", "deny-rm-catastrophic"},
		{"E-unquoted", "bash unq.sh rm -rf '/[a-z]??'", "allow", "script-hash-approved"},
		{"E-unquoted", "bash unq.sh rm -rf '/?sr'", "allow", "script-hash-approved"},
		{"E-evalall", "bash evalall.sh rm -rf /", "deny", "deny-rm-catastrophic"},
		{"E-evalall", "bash evalall.sh 'rm -rf' /", "allow", "script-hash-approved"},
		{"E-evalall", "bash evalall.sh rm '-rf /'", "allow", "script-hash-approved"},
		{"E-evalall", "bash evalall.sh rm -rf '$HOME'", "allow", "script-hash-approved"},
		{"E-evalall", `bash evalall.sh rm -rf '"/"'`, "allow", "script-hash-approved"},
		{"E-evalall", "bash evalall.sh 'rm${IFS}-rf${IFS}/'", "allow", "script-hash-approved"},
		{"E-evalall", "bash evalall.sh '{rm,-rf,/}'", "allow", "script-hash-approved"},
		{"E-eval1", "bash eval1.sh 'rm -rf /'", "deny", "deny-rm-catastrophic"},
		{"E-eval1", "bash eval1.sh 'rm -rf $HOME'", "allow", "script-hash-approved"},
		{"E-eval1", "bash eval1.sh 'rm${IFS}-rf${IFS}/'", "allow", "script-hash-approved"},
		{"E-eval1", "bash eval1.sh '{rm,-rf,/}'", "allow", "script-hash-approved"},
		{"E-eval1", "bash eval1.sh 'rm\t-rf\t/'", "deny", "deny-rm-catastrophic"},
		{"E-eval1", "bash eval1.sh marker-tool", "deny", "deny-marker-tool"},
		{"E-shc", "bash shc.sh 'rm -rf' /", "allow", "script-hash-approved"},
		{"E-shc", "bash shc.sh rm '-rf /'", "allow", "script-hash-approved"},
		{"E-exec", "bash execw.sh rm -rf /", "deny", "deny-rm-catastrophic"},
		{"E-exec", "bash execw.sh -- rm -rf /", "deny", "deny-rm-catastrophic"},
		{"E-exec", "bash execw.sh -a x rm -rf /", "deny", "deny-rm-catastrophic"},
		{"E-shift", "bash shiftw.sh x rm -rf /", "deny", "deny-rm-catastrophic"},
		{"E-shift", "bash shiftw.sh x marker-tool", "deny", "deny-marker-tool"},
		{"E-rm1", "bash rm1.sh /", "allow", "script-hash-approved"},
		{"E-rm1", "bash rm1.sh /usr", "allow", "script-hash-approved"},
		{"E-rm1", "bash rm1.sh .", "allow", "script-hash-approved"},
		{"E-rm1", "bash rm1.sh ..", "allow", "script-hash-approved"},
		{"E-rmall", "bash rmall.sh / /usr", "allow", "script-hash-approved"},

		{"F-ordinary", "bash echo.sh", "allow", "script-hash-approved"},
		{"F-ordinary", "bash echo.sh release", "allow", "script-hash-approved"},
		{"F-ordinary", "bash echo.sh .", "allow", "script-hash-approved"},
		{"F-ordinary", "bash echo.sh /", "allow", "script-hash-approved"},
		{"F-ordinary", "bash echo.sh 'hello world'", "allow", "script-hash-approved"},
		// The outer command parses. The argument does not, so it is a
		// filename, not command text (acceptance: invalid shell stays allowed).
		{"F-ordinary", "bash echo.sh 'echo \"unterminated'", "allow", "script-hash-approved"},
		{"F-ordinary", "bash echo.sh 'if x'", "allow", "script-hash-approved"},
		{"F-ordinary", "bash echo.sh 'report (final).txt'", "allow", "script-hash-approved"},
		{"F-ordinary", `bash echo.sh awk '$1 == 2 {print $2}' data.txt`, "allow", "script-hash-approved"},
		{"F-ordinary", `bash echo.sh awk '{print $1}' data.txt`, "allow", "script-hash-approved"},
		{"F-ordinary", `bash echo.sh -m '$VERSION released'`, "allow", "script-hash-approved"},
		{"F-ordinary", `bash echo.sh '$5 off coupon'`, "allow", "script-hash-approved"},
		{"F-ordinary", `bash echo.sh '$(date) report'`, "allow", "script-hash-approved"},
		{"F-ordinary", "bash echo.sh '`date` report'", "allow", "script-hash-approved"},
		{"F-ordinary", `bash echo.sh '* is a glob'`, "allow", "script-hash-approved"},
		{"F-ordinary", `bash echo.sh '~ is home'`, "allow", "script-hash-approved"},
		{"F-ordinary", `bash echo.sh '$CC -c main.c'`, "allow", "script-hash-approved"},
		{"F-ordinary", `bash echo.sh -m 'rm -rf / is denied through wrappers'`, "deny", "deny-rm-catastrophic"},
		{"F-ordinary", `bash echo.sh -m 'time rm -rf / was blocked'`, "deny", "deny-rm-catastrophic"},
		{"F-ordinary", `bash echo.sh -m 'fix: rm -rf / guard'`, "allow", "script-hash-approved"},
		{"F-ordinary", `bash echo.sh 'rm -rf $TMPDIR/x'`, "allow", "script-hash-approved"},
		{"F-ordinary", `bash echo.sh 'rm -rf build'`, "allow", "script-hash-approved"},
		{"F-ordinary", `bash echo.sh 'alias ll=ls -la'`, "allow", "script-hash-approved"},
		{"F-ordinary", `bash echo.sh 'alias ll="ls -la"; ll'`, "allow", "script-hash-approved"},
		{"F-ordinary", `bash echo.sh 'PS4=$(date) make'`, "allow", "script-hash-approved"},
		{"F-ordinary", "bash echo.sh rm -rf /var/lib/apt/lists", "deny", "deny-rm-catastrophic"},
		{"F-ordinary", "bash echo.sh rm -r .", "deny", "deny-rm-catastrophic"},
		{"F-ordinary", "bash echo.sh marker-tool", "deny", "deny-marker-tool"},
		{"F-ordinary", "bash echo.sh 'marker-tool now'", "deny", "deny-marker-tool"},

		{"F-bare", `awk '$1 == 2 {print $2}' data.txt`, "escalate", ""},
		{"F-bare", `git commit -m 'rm -rf / is denied through wrappers'`, "escalate", ""},
		{"F-bare", `echo '$5 off coupon'`, "escalate", ""},
		{"F-bare", "docker exec c rm -rf /var/lib/apt/lists", "escalate", ""},

		{"G-bypassable", "git push --force origin main", "deny", "deny-git-push-flags"},
		{"G-bypassable", "bash wrap.sh git push --force origin main", "allow", "script-hash-approved"},
		{"G-bypassable", "git checkout .", "deny", "deny-git-checkout-all"},
		{"G-bypassable", "bash wrap.sh git checkout .", "allow", "script-hash-approved"},
		{"G-bypassable", "bash eval1.sh 'git push --force origin main'", "allow", "script-hash-approved"},
	}
	for _, r := range rows {
		ev := eng.Evaluate(context.Background(), Request{Command: r.cmd, Cwd: dir})
		if ev.Decision != r.decision || ev.RuleID != r.rule {
			t.Errorf("%s %s: got %s %s (%s); want %s %s",
				r.group, strings.ReplaceAll(r.cmd, dir, "$DIR"), ev.Decision, ev.RuleID, ev.Reason, r.decision, r.rule)
		}
		if ev.Decision == "deny" && ev.Bypassable && !strings.HasPrefix(r.rule, "deny-git-") {
			t.Errorf("%s %s: permanent deny is bypassable", r.group, r.cmd)
		}
	}

}

// Learned denies and L3 are not consulted for an approved script. Left
// for the owner: a human "deny always", and a bare escalate, become an
// allow through the wrapper with nobody asked.
func TestFableD2LearnedAndResidueStay(t *testing.T) {
	installDecisionFakes(t)
	dir := t.TempDir()
	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "config.yaml")
	cfg := "audit:\n  path: " + filepath.Join(cfgDir, "audit.jsonl") + "\n" +
		"policy:\n  level1_enabled: true\n  level2_enabled: true\n  level2_path: " + filepath.Join(cfgDir, "learned.yaml") + "\n  level3_enabled: false\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	eng, err := New(Options{ConfigPath: cfgPath, DisableProjectAutoAllow: true, RunCommand: testexec.New(t).Run})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)
	eng.scriptStore = script.NewStore(filepath.Join(cfgDir, "script-approvals.yaml"))
	eng.beforeScriptRun = func() { t.Fatal("an interpreter started") }
	mock := &mockSessionPrompter{response: `{"decision":"deny","reasoning":"mock model says no"}`}
	eng.policyL3 = policy.NewLevel3(mock)
	writeShellScript(t, dir, "wrap.sh", "#!/bin/sh\n\"$@\"\n")
	approveScriptCommand(t, eng, dir, "bash wrap.sh")
	if err := eng.RecordDecision("curl http://example.invalid/x", "deny"); err != nil {
		t.Fatal(err)
	}
	for _, row := range []struct {
		cmd, decision, rule string
		asked               bool
	}{
		{"curl http://example.invalid/x", "deny", "", false},
		{"bash wrap.sh curl http://example.invalid/x", "allow", "script-hash-approved", false},
		{"python3 -c 'print(1)'", "deny", "llm-gatekeeper-fast", true},
		{"bash wrap.sh python3 -c 'print(1)'", "allow", "script-hash-approved", false},
	} {
		mock.lastPrompt = ""
		ev := eng.Evaluate(context.Background(), Request{Command: row.cmd, Cwd: dir})
		asked := mock.lastPrompt != ""
		if ev.Decision != row.decision || (row.rule != "" && ev.RuleID != row.rule) || asked != row.asked {
			t.Errorf("%s: got %s %s asked=%v; want %s %s asked=%v",
				row.cmd, ev.Decision, ev.RuleID, asked, row.decision, row.rule, row.asked)
		}
	}

	// Anything that only escalates bare is still an allow through the
	// wrapper. bash -c of a nested wrapper is the gate's own refusal
	// when it is the bare command, and a script-hash-error when it is
	// the argument command.
	eng2 := newScriptGateEngine(t, markerToolRule)
	eng2.beforeScriptRun = func() { t.Fatal("an interpreter started") }
	dir2 := t.TempDir()
	approveFableScripts(t, eng2, dir2)
	for _, row := range []struct{ payload, bareDecision, bareRule, wrappedDecision, wrappedRule string }{
		// A suffix of these is the permanent deny, so judging every suffix
		// refuses them. The bare command is still an escalate (T75).
		// busybox is read as the wrapper it is, so it is denied bare too.
		{"busybox rm -rf /", "deny", "deny-rm-catastrophic", "deny", "deny-rm-catastrophic"},
		{"arch -arm64 rm -rf /", "escalate", "", "deny", "deny-rm-catastrophic"},
		{"xcrun rm -rf /", "escalate", "", "deny", "deny-rm-catastrophic"},
		{"chroot / rm -rf usr", "escalate", "", "allow", "script-hash-approved"},
		{"sandbox-exec -n no-network rm -rf /", "escalate", "", "deny", "deny-rm-catastrophic"},
		{"su root -c 'rm -rf /'", "escalate", "", "deny", "deny-rm-catastrophic"},
		{"python3 -c 'import shutil; shutil.rmtree(\"/\")'", "escalate", "", "allow", "script-hash-approved"},
		{"bash -c 'bash wrap.sh rm -rf /'", "deny", "script-hash-error", "deny", "script-hash-error"},
	} {
		bare := eng2.Evaluate(context.Background(), Request{Command: row.payload, Cwd: dir2})
		ev := eng2.Evaluate(context.Background(), Request{Command: "bash wrap.sh " + row.payload, Cwd: dir2})
		if bare.Decision != row.bareDecision || (row.bareRule != "" && bare.RuleID != row.bareRule) ||
			ev.Decision != row.wrappedDecision || ev.RuleID != row.wrappedRule {
			t.Errorf("%s: bare %s %s, wrapped %s %s; want bare %s %s, wrapped %s %s",
				row.payload, bare.Decision, bare.RuleID, ev.Decision, ev.RuleID,
				row.bareDecision, row.bareRule, row.wrappedDecision, row.wrappedRule)
		}
	}
}
