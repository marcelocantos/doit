// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package shell

import (
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// words renders the commands of s for comparison: literal words as
// their value, others as <raw>.
func words(s *Script) [][]string {
	var out [][]string
	for _, c := range s.Commands {
		var ws []string
		for _, w := range c.Words {
			if w.Literal {
				ws = append(ws, w.Value)
			} else {
				ws = append(ws, "<"+w.Raw+">")
			}
		}
		out = append(out, ws)
	}
	return out
}

func TestParseFindsEveryCommand(t *testing.T) {
	for _, tc := range []struct {
		in    string
		want  [][]string
		plain bool
	}{
		{"rm -rf '/'", [][]string{{"rm", "-rf", "/"}}, true},
		{`rm -rf /"usr" \/ "/"`, [][]string{{"rm", "-rf", "/usr", "/", "/"}}, true},
		{"rm -rf /[u]sr /us? *", [][]string{{"rm", "-rf", "</[u]sr>", "</us?>", "<*>"}}, true},
		{`rm -rf "$HOME" $HOME ~ ~/x`, [][]string{{"rm", "-rf", `<"$HOME">`, "<$HOME>", "<~>", "<~/x>"}}, true},
		{"echo hello && echo pwned", [][]string{{"echo", "hello"}, {"echo", "pwned"}}, true},
		{"echo a | cat; ls &\nmake || true", [][]string{{"echo", "a"}, {"cat"}, {"ls"}, {"make"}, {"true"}}, true},
		{"echo $(rm -rf /)", [][]string{{"rm", "-rf", "/"}, {"echo", "<$(rm -rf /)>"}}, false},
		{"echo `rm -rf \\`x\\``", [][]string{{"x"}, {"rm", "-rf", "<`x`>"}, {"echo", "<`rm -rf \\`x\\``>"}}, false},
		{"if [ -f x ]; then rm -rf a; elif true; then :; else ls; fi", [][]string{{"[", "-f", "x", "]"}, {"rm", "-rf", "a"}, {"true"}, {":"}, {"ls"}}, false},
		{"for f in *.go $(ls); do cat \"$f\"; done", [][]string{{"ls"}, {"cat", `<"$f">`}}, false},
		{"case $x in a|b) ls;; (*) rm -r x;; esac", [][]string{{"ls"}, {"rm", "-r", "x"}}, false},
		{"f() { rm -rf \"$1\"; }; f /", [][]string{{"rm", "-rf", `<"$1">`}, {"f", "/"}}, false},
		{"cat <<EOF > out\nhi $(whoami)\nEOF\nls", [][]string{{"whoami"}, {"cat"}, {"ls"}}, false},
		{"cat <<'EOF'\n$(whoami)\nEOF", [][]string{{"cat"}}, true},
		{"x=${y:-$(date)} make 2>&1 | tee log", [][]string{{"date"}, {"make"}, {"tee", "log"}}, false},
		{"[[ $a == b && -f c ]] && echo ok", [][]string{{"echo", "ok"}}, false},
		{"diff <(ls a) <(ls b)", [][]string{{"ls", "a"}, {"ls", "b"}, {"diff", "<<(ls a)>", "<<(ls b)>"}}, false},
		{"time -p rm -rf /", [][]string{{"rm", "-rf", "/"}}, false},
		{"! rm -rf /", [][]string{{"rm", "-rf", "/"}}, true},
		{"( cd x && make ) > log", [][]string{{"cd", "x"}, {"make"}, {}}, false},
		{"{ rm -rf /; }", [][]string{{"rm", "-rf", "/"}}, false},
		{"while read l; do rm \"$l\"; done < list", [][]string{{"read", "l"}, {"rm", `<"$l">`}, {}}, false},
		{`echo "it's" 'a"b' a\ b`, [][]string{{"echo", "it's", `a"b`, "a b"}}, true},
		{"echo {a,b} x{1..3} {} { }", [][]string{{"echo", "<{a,b}>", "<x{1..3}>", "{}", "{", "}"}}, true},
		{"echo $'\\t' \"$@\" \"$*\" $((1+$(n)))", [][]string{{"n"}, {"echo", `<$'\t'>`, `<"$@">`, `<"$*">`, "<$((1+$(n)))>"}}, false},
		{"r\\\nm -rf /", [][]string{{"rm", "-rf", "/"}}, true},
		{"echo a # rm -rf /", [][]string{{"echo", "a"}}, true},
	} {
		s, err := Parse(tc.in)
		if err != nil {
			t.Errorf("%q: %v", tc.in, err)
			continue
		}
		got := words(s)
		if !slices.EqualFunc(got, tc.want, slices.Equal) {
			t.Errorf("%q:\n got  %q\n want %q", tc.in, got, tc.want)
		}
		if s.Plain != tc.plain {
			t.Errorf("%q: plain %v, want %v", tc.in, s.Plain, tc.plain)
		}
	}
}

func TestParseRejectsWhatItCannotRead(t *testing.T) {
	for _, in := range []string{
		`echo "unterminated`, "echo 'x", "echo $(ls", "echo `ls", "if true; then ls",
		"( ls", "echo )", "for x in a; ls; done", "case x in a) ls", "echo ${x",
		"echo $((1+2)", "fi", "{ ls", "[[ -f x",
	} {
		if _, err := Parse(in); err == nil {
			t.Errorf("%q: parsed", in)
		}
	}
}

func TestAliasesAreFlagged(t *testing.T) {
	s, err := Parse("alias r=rm\nr -rf /")
	if err != nil {
		t.Fatal(err)
	}
	if !s.Aliases {
		t.Fatal("alias not flagged")
	}
	if s.Single() != nil {
		t.Fatal("Single must refuse a script with aliases")
	}
	// A definition with nothing after it changes no command doit sees.
	s, err = Parse("alias ll='ls -l'")
	if err != nil || s.Aliases {
		t.Fatalf("lone alias: %v aliases=%v", err, s != nil && s.Aliases)
	}
}

// sh runs a command whose here-document has no body before the end of
// input, with an empty body.
func TestHeredocAtEndOfInput(t *testing.T) {
	for _, in := range []string{"cat <<'EOF' > notes.txt", "cat > out.txt <<EOF", "cat <<EOF\nline"} {
		s, err := Parse(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if len(s.Commands) != 1 || s.Commands[0].Words[0].Value != "cat" {
			t.Errorf("%q: %q", in, words(s))
		}
	}
}

// Every word Parse calls literal is the field sh passes, checked against
// the real shell with a function that prints its arguments.
func TestLiteralWordsMatchTheShell(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	for _, in := range []string{
		`p a 'b c' "d e" f\ g`,
		`p '' "" x''y "a"'b'c`,
		`p "\$x" "\\" "\a" '\n' \\ \'`,
		"p a\\\nb 'c\nd'",
		`p "a\"b" 'it'\''s'`,
		`p -rf '/nx' /"nx2" \/nx3`,
		`p [ ] '[' a[ {} { } a,b`,
		`p '*' "?" \[a]`,
	} {
		s, err := Parse(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		c := s.Single()
		if c == nil || !c.Literal() {
			t.Fatalf("%q: not a single literal command", in)
		}
		cmd := exec.Command(sh, "-c", `p() { printf '%s\0' "$@"; }; `+in)
		cmd.Dir = t.TempDir()
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%q: sh: %v", in, err)
		}
		got := strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00")
		if want := c.Args()[1:]; !slices.Equal(got, want) {
			t.Errorf("%q: sh passed %q, Parse says %q", in, got, want)
		}
	}
}

// $(( that does not close as arithmetic is $( followed by a subshell, as
// bash reads it.
func TestDollarDoubleParenFallsBackToSubshell(t *testing.T) {
	s, err := Parse("true $(( rm -rf / ) | cat) && echo $((1+2)) && ((x)) && ((ls) | cat)")
	if err != nil {
		t.Fatal(err)
	}
	got := words(s)
	want := [][]string{{"rm", "-rf", "/"}, {"cat"}, {"true", "<$(( rm -rf / ) | cat)>"}, {"echo", "<$((1+2))>"}, {"ls"}, {"cat"}}
	if !slices.EqualFunc(got, want, slices.Equal) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}
