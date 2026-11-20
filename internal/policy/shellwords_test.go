// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"testing"

	"github.com/marcelocantos/doit/internal/config"
)

// Defect hunt 2026-11-20 finding 1: the permanent rule judges the words
// the shell will pass, not the text as written. Each command below makes
// sh run rm with a recursive option and /, /usr or the home directory,
// or may do so depending on a value doit cannot see; all were escalate
// before the fix, so a human approval token allowed them.
func TestPermanentRuleJudgesShellWords(t *testing.T) {
	l1 := NewLevel1(config.DefaultRules())
	for _, cmd := range []string{
		`rm -rf '/'`, `rm -rf "/"`, `rm -rf \/`, `rm -rf /"usr"`, `rm -rf /'usr'/`,
		`rm -rf /[u]sr`, `rm -rf /us?`, `rm -rf "$HOME"`, `rm -rf $HOME`, `rm -rf ${HOME}/`,
		`rm -rf "$(pwd)"`, "rm -rf `pwd`", `rm -rf {/,x}`, `rm -rf ~root`, `rm -rf ~`,
		`r''m -rf /`, `"rm" -rf /`, `\rm -rf /`, `rm -r"f" /`, `rm '-rf' /`, `rm -f -r /`,
		`/bin/rm -rf /`, `command rm -rf /`, `env rm -rf /`, `env X=1 rm -rf /`,
		`sudo rm -rf /`, `sudo -u root rm -rf /usr`, `exec rm -rf /`, `nice -n 5 rm -rf /`,
		`time rm -rf /`, `nohup rm -rf / &`,
		`echo ok && rm -rf /`, `true; rm -rf /usr`, `ls | rm -rf /`, "echo ok\nrm -rf /",
		`echo $(rm -rf /)`, "echo `rm -rf /`", `(rm -rf /)`, `{ rm -rf /; }`,
		`if true; then rm -rf /; fi`, `for d in /; do rm -rf "$d"; done`,
		`f() { rm -rf "$1"; }; f /`, `sh -c 'rm -rf /'`, `bash -lc "rm -rf /usr"`,
		`eval "rm -rf /"`, `eval rm -rf /`, `eval "$CMD"`, `sh -c "$CMD"`,
		`rm -rf $DIR`, `rm $FLAGS /`, `rm -f $ARGS`, `$CMD -rf /`, `"$RM" -rf /`, `$CMD`,
		`x=/; rm -rf $x`, "alias r=rm\nr -rf /", `rm -rf "/"usr`,
		// Unreadable: what the shell will run cannot be known.
		`rm -rf "/`, `rm -rf $(`,
	} {
		r := l1.Evaluate(&Request{Command: cmd})
		if r.Decision != Deny || r.Bypassable {
			t.Errorf("%q: %v (bypassable %v, rule %s)", cmd, r.Decision, r.Bypassable, r.RuleID)
		}
		// The approval path re-runs L1 with Retry; it must still deny.
		if r := l1.Evaluate(&Request{Command: cmd, Retry: true}); r.Decision != Deny || r.Bypassable {
			t.Errorf("%q with retry: %v", cmd, r.Decision)
		}
	}
}

// What the permanent rule does not decide: commands whose words cannot
// name a protected path or cannot be a recursive removal.
func TestPermanentRuleLeavesOrdinaryRemovals(t *testing.T) {
	l1 := NewLevel1(config.DefaultRules())
	for _, cmd := range []string{
		`rm -rf build`, `rm -rf ./build "out dir"`, `rm -f "$FILE"`, `rm -f *.o`,
		`rm build/*.o`, `rm -r -- -x`, `echo rm -rf /`, `git commit -m "rm -rf /"`,
		`rm -f ~/x`, `ls /`, `"$GO" test ./...`, `cat "$HOME/notes"`, `rm -rf "build/x"`,
	} {
		r := l1.Evaluate(&Request{Command: cmd})
		if r.Decision == Deny && !r.Bypassable {
			t.Errorf("%q: permanently denied: %s", cmd, r.Reason)
		}
	}
}

// Config rules read shell words too, and an unknown word that could be
// the rejected flag is taken as present.
func TestConfigRulesJudgeShellWords(t *testing.T) {
	l1 := NewLevel1(config.DefaultRules())
	for _, cmd := range []string{
		`git push --force`, `git push '--force'`, `"git" push --force`, `git "push" -f`,
		`echo ok && git push --force`, `sudo git push --force`, `git push $FLAGS`,
		`git checkout .`, `git checkout "."`, `cd x && git checkout -- .`, `git checkout "$X"`,
		`git reset --hard`, `git reset "--hard"`, `make -j8`, `make "-j"`,
	} {
		r := l1.Evaluate(&Request{Command: cmd})
		if r.Decision != Deny {
			t.Errorf("%q: %v, want deny", cmd, r.Decision)
		}
	}
	for _, cmd := range []string{`git push origin main`, `git checkout main`, `git status`, `make`} {
		if r := l1.Evaluate(&Request{Command: cmd}); r.Decision == Deny {
			t.Errorf("%q: denied by %s", cmd, r.RuleID)
		}
	}
}
