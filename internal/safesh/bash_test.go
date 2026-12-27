// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

//go:build darwin

package safesh

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// agentShell is the shell language agents write, one construct per
// script. Each uses only the builtins and the harmless programs listed
// in harmless, and writes only relative files in a fresh folder.
var agentShell = []struct{ name, script string }{
	{"heredoc expands", "v=world\ncat <<EOF\nhello $v $(echo sub) $((1+2))\nEOF"},
	{"heredoc quoted", "v=world\ncat <<'EOF'\nhello $v $(echo sub)\nEOF"},
	{"heredoc to a file", "cat > f.txt <<EOF\nline one\nline two\nEOF\nwc -l < f.txt | tr -d ' '; cat f.txt"},
	{"heredoc with tabs stripped", "cat <<-EOF\n\tindented\n\tEOF"},
	{"heredoc into a program", "tr a-z A-Z <<EOF\nshout\nEOF"},
	{"here string", `tr a-z A-Z <<< "quiet"`},
	{"pipeline", `printf '%s\n' b a c a | sort | uniq -c | tr -s ' '`},
	{"pipeline status", `false | true; echo $?; set -o pipefail; false | true; echo $?`},
	{"command substitution", `a=$(echo one); b="$(printf '%s-%s' "$a" "$(echo two)")"; echo "$b"`},
	{"backticks", "echo `echo old style`"},
	{"substitution trims newlines", `x=$(printf 'a\n\n\n'); echo "[$x]"`},
	{"and or", `true && echo yes || echo no; false && echo yes || echo no`},
	{"for loop", `for i in 1 2 3; do printf '%s,' "$i"; done; echo`},
	{"for over words", `list="a b c"; for w in $list; do echo "<$w>"; done`},
	{"c style for", `for ((i=0; i<3; i++)); do echo $i; done`},
	{"while read", "printf 'x y\\nz\\n' > in.txt\nwhile IFS= read -r line; do echo \"[$line]\"; done < in.txt"},
	{"while with a pipe", `printf '1\n2\n3\n' | while read -r n; do echo $((n*2)); done`},
	{"until", `n=0; until [ $n -ge 3 ]; do n=$((n+1)); done; echo $n`},
	{"break continue", `for i in 1 2 3 4 5; do [ $i = 2 ] && continue; [ $i = 4 ] && break; echo $i; done`},
	{"set -e stops", `set -e; echo before; false; echo after`},
	{"set -e spares conditions", `set -e; false || echo recovered; if false; then :; fi; echo end`},
	{"set -e in a function", `set -e; f() { false; echo unreachable; }; f; echo after`},
	{"set -u", `(set -u; echo "${missing:-default}"; echo "$missing"; echo unreachable) 2>/dev/null; [ $? -ne 0 ] && echo stopped`},
	{"set -euo pipefail", `set -euo pipefail; echo ok | grep -c ok; echo no | grep -c yes; echo unreachable`},
	{"exit status", `(exit 3); echo $?; sh_status() { return 4; }; sh_status; echo $?`},
	{"exit ends", `echo a; exit 5; echo b`},
	{"negation", `! false && echo flipped; ! true || echo flipped again`},
	{"if elif else", `x=2; if [ $x = 1 ]; then echo one; elif [ $x = 2 ]; then echo two; else echo other; fi`},
	{"double bracket", `s=release-1.2; [[ $s == release-* ]] && echo glob; [[ $s =~ ^release-([0-9]+) ]] && echo "${BASH_REMATCH[1]}"`},
	{"file tests", `echo x > f; mkdir d; [ -f f ] && [ -d d ] && [ ! -e nope ] && [ -s f ] && echo all`},
	{"string tests", `a=""; b=x; [ -z "$a" ] && [ -n "$b" ] && [ "$b" != "$a" ] && echo strings`},
	{"numeric tests", `[ 3 -gt 2 ] && [ 2 -le 2 ] && (( 5 > 4 )) && echo numbers`},
	{"case", `for f in a.go b.md c; do case "$f" in *.go) echo go;; *.md|*.txt) echo doc;; *) echo other;; esac; done`},
	{"functions and locals", `g=global; f() { local g=inner; echo "$g $1 $#"; }; f arg extra; echo "$g"`},
	{"arrays", `a=(one "two words" three); echo "${#a[@]}"; for x in "${a[@]}"; do echo "<$x>"; done; echo "${a[1]}"; a+=(four); echo "${a[@]:2}"`},
	{"positional", `set -- a "b c" d; echo "$#"; shift; echo "$1"; for x in "$@"; do echo "[$x]"; done`},
	{"defaults", `unset v; echo "${v:-fallback}"; echo "${v:=assigned}"; echo "$v"; echo "${v:+set}"`},
	{"trimming", `p=/a/b/c.tar.gz; echo "${p##*/}"; echo "${p%/*}"; echo "${p%%.*}"; echo "${p#/a}"`},
	{"replace and slice", `s=hello-world; echo "${s/world/there}"; echo "${s//l/L}"; echo "${#s}"; echo "${s:6}"; echo "${s:0:5}"`},
	{"arithmetic", `x=7; echo $((x*6)) $((x/2)) $((x%4)) $(( (x+1) * 2 )); ((x+=3)); echo $x`},
	{"brace expansion", `echo {a,b,c}.txt file{1..3}`},
	{"globbing", `touch a.log b.log c.txt; echo *.log; for f in *.txt; do echo "$f"; done; echo nothing-*`},
	{"quoting", `v="a  b"; echo $v; echo "$v"; echo '$v'; echo "it's \"quoted\""; echo $'tab\there'`},
	{"word splitting", `v="one two"; set -- $v; echo $#; set -- "$v"; echo $#`},
	{"redirect out and append", `echo one > f; echo two >> f; cat f`},
	{"redirect stderr", `{ echo out; echo err >&2; } 2>/dev/null; { echo out; echo err >&2; } 2>&1 | sort`},
	{"redirect both", `{ echo out; echo err >&2; } &> both.txt; sort both.txt; { echo a; echo b >&2; } > all.txt 2>&1; sort all.txt`},
	{"redirect in", `printf 'c\nb\na\n' > in; sort < in; sort < in > out; cat out`},
	{"group and subshell", `x=1; { x=2; }; echo $x; (x=3; cd /; echo "$x"); echo $x; pwd | grep -c /`},
	{"cd is tracked", `mkdir -p sub/deep; cd sub/deep; basename "$PWD"; cd ..; basename "$PWD"; cd - >/dev/null; basename "$PWD"`},
	// (diff is not used here: Apple's copies a pipe to /tmp, which this
	// test's policy does not open. Under the real policy it works.)
	{"process substitution", `cat <(printf 'a\nb\n') <(printf 'c\n') | tr '\n' ' '; echo $?`},
	{"process substitution read", `while read -r l; do echo "got $l"; done < <(printf 'x\ny\n')`},
	{"background and wait", `sleep 0.1 & pid=$!; wait $pid; echo "waited $?"; (exit 2) & wait $!; echo $?`},
	{"trap exit", `trap 'echo cleanup' EXIT; echo body`},
	{"env prefix", `X=1 awk 'BEGIN{print ENVIRON["X"]}'; echo "[${X:-unset}]"; export Y=2; awk 'BEGIN{print ENVIRON["Y"]}'`},
	{"printf", `printf '%5.2f|%-4s|%03d|%s\n' 3.14159 ab 7 "x y"; printf '%s\n' a b`},
	{"echo flags", `echo -n no-newline; echo; echo -e 'a\tb'`},
	{"read fields", `echo "k=v more" | { IFS='= ' read -r k v rest; echo "$k|$v|$rest"; }`},
	{"xargs", `printf 'a\nb\n' | xargs -I{} echo item-{}`},
	{"sed awk cut", `printf 'x:1\ny:2\n' | sed 's/:/=/' | awk -F= '{print $2, $1}' | cut -d' ' -f1`},
	{"grep status", `printf 'a\nb\n' > f; grep -q a f && echo found; grep -q z f || echo missing; grep -c . f`},
	{"head tail wc", `printf '1\n2\n3\n4\n' > f; head -2 f; tail -1 f; wc -l < f | tr -d ' '`},
	{"command -v", `command -v cat >/dev/null && echo have; command -v no-such-program-here >/dev/null || echo lack`},
	{"missing program status", `no-such-program-here 2>/dev/null; echo $?`},
	{"printf precision", `printf '%.3f %5.1f%%\n' 2.71828 99.44`},
	{"comments and continuation", "# a comment\necho one \\\n  two # trailing\necho three"},
	{"semicolons and newlines", "a=1; b=2\nc=3\necho $a$b$c"},
	{"nested quotes in substitution", `echo "$(echo "inner $(echo "deep")")"`},
	{"test and brackets exit", `[ -f nope ]; echo $?; test -d .; echo $?`},
	{"here doc in loop", "for n in 1 2; do cat <<EOF\nn=$n\nEOF\ndone"},
	{"tee", `echo data | tee copy.txt | tr a-z A-Z; cat copy.txt`},
	{"date arithmetic free", `start=5; end=9; echo "took $((end-start))s"`},
	{"local array and join", `f() { local IFS=,; local -a xs=(a b c); echo "${xs[*]}"; }; f`},
	{"mapfile-free line count", `n=$(printf 'a\nb\nc\n' | wc -l); echo $((n))`},
	{"true false colon", `:; true; echo $?; false; echo $?`},
}

// knownGaps are constructs the interpreter (mvdan.cc/sh v3.15) does not
// do as bash does. Each must fail or differ visibly, never silently do
// something else; when one starts matching bash, move it to agentShell.
var knownGaps = []struct{ name, script, bash string }{
	{"PIPESTATUS is empty", `true | false | true; echo "${PIPESTATUS[*]}"`, "0 1 0\n"},
	{"file descriptors above 2", `exec 3>&1; echo via-three >&3`, "via-three\n"},
	// The interpreter prints "unhandled redirect op: <>" and applies no
	// redirect, so the file is never opened.
	{"read-write redirect <>", `echo 0123456789 > f; echo new 1<>f; read x < f; echo "$x"`, "new\n"},
}

// harmless are the only programs the differential test starts.
var harmless = []string{"cat", "tr", "wc", "sort", "uniq", "grep", "sed", "awk", "cut", "head", "tail",
	"xargs", "tee", "sleep", "basename", "touch", "mkdir", "echo", "printf", "true", "false", "test", "["}

// What agents write must behave under safesh as it does under bash:
// same output, same exit status. Programs run inside the kernel guard,
// so this also shows ordinary work is unchanged by it.
func TestAgentShellMatchesBash(t *testing.T) {
	skipIfNested(t)
	var allowed []string
	for _, name := range harmless {
		allowed = append(allowed, "/bin/"+name, "/usr/bin/"+name)
	}
	same := 0
	for _, c := range agentShell {
		bashDir, ourDir := realPath(t.TempDir()), realPath(t.TempDir())
		// safesh makes the pipes for <(...) in the policy's temporary
		// folder, never in TMPDIR; both are set to the same folder here.
		t.Setenv("TMPDIR", ourDir)
		ref := exec.Command("/bin/bash", "--noprofile", "--norc", "-c", c.script)
		ref.Dir, ref.Env = bashDir, []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "TMPDIR=" + bashDir}
		env := []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "TMPDIR=" + ourDir}
		var refOut bytes.Buffer
		ref.Stdout = &refOut
		refStatus := 0
		if err := ref.Run(); err != nil {
			refStatus = ref.ProcessState.ExitCode()
		}

		null, err := os.Open(os.DevNull)
		if err != nil {
			t.Fatal(err)
		}
		// Programs write at once, each through a copier of its own.
		var out, errs syncBuffer
		status := Run(context.Background(), c.script, Options{
			Policy: &Policy{Home: filepath.Dir(ourDir), Temp: []string{ourDir}},
			Dir:    ourDir, Env: env, Stdin: null, Stdout: &out, Stderr: &errs, Quiet: true,
			Exec: guardedOnly(t, allowed...),
		})
		null.Close()
		if out.String() == refOut.String() && status == refStatus {
			same++
			continue
		}
		t.Errorf("%s: differs from bash\n script: %s\n bash:   %q status %d\n safesh: %q status %d\n stderr: %s",
			c.name, c.script, refOut.String(), refStatus, out.String(), status, errs.String())
	}
	t.Logf("%d of %d constructs behave as in bash", same, len(agentShell))
}

func TestKnownGapsStillDiffer(t *testing.T) {
	skipIfNested(t)
	for _, c := range knownGaps {
		dir := realPath(t.TempDir())
		var out, errs syncBuffer
		Run(context.Background(), c.script, Options{
			Policy: &Policy{Home: filepath.Dir(dir), Temp: []string{dir}}, Dir: dir,
			Env: []string{"PATH=/usr/bin:/bin"}, Stdout: &out, Stderr: &errs, Quiet: true,
			Exec: guardedOnly(t),
		})
		if out.String() == c.bash {
			t.Errorf("%s now matches bash: move it into agentShell and update docs/safesh.md", c.name)
		}
	}
}
