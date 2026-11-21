// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"os"
	"path/filepath"
	"testing"
)

// 🎯T68: a recursive removal of a protected path is permanently denied
// however the path, the directory or the command is spelled. Every row
// goes to L1 only; nothing is executed.

type t68Row struct {
	cmd string
	cwd string // "" means the test's temporary directory
}

func t68Check(t *testing.T, rows []t68Row, wantDeny bool) {
	t.Helper()
	l1 := NewLevel1(nil)
	tmp := t.TempDir()
	for _, r := range rows {
		cwd := r.cwd
		if cwd == "" {
			cwd = tmp
		}
		res := l1.Evaluate(&Request{Command: r.cmd, Cwd: cwd})
		denied := res.Decision == Deny && !res.Bypassable
		if denied != wantDeny {
			t.Errorf("%q in %s: %v %s (bypassable %v): %s", r.cmd, cwd, res.Decision, res.RuleID, res.Bypassable, res.Reason)
		}
	}
}

// This Mac's system volume is case-insensitive (`ls -d /USR /uſr` both
// resolve), so these spellings name the protected directories.
func TestT68CaseSpellingsAreDenied(t *testing.T) {
	t68Check(t, []t68Row{
		{cmd: "rm -rf /USR"},
		{cmd: "rm -rf /Usr/local"},
		{cmd: "rm -rf /APPLICATIONS"},
		{cmd: "rm -rf /users"},
		{cmd: "rm -rf /PRIVATE/ETC"},
		{cmd: "rm -rf /LIBRARY"},
		{cmd: "rm -rf /uſr"}, // U+017F folds to s
		{cmd: "rm -rf /VOLUMES/Data"},
		{cmd: "RM -rf /"},
		{cmd: "/BIN/RM -rf /"},
		{cmd: "Rm -rf /etc"},
		{cmd: "SUDO rm -rf /"},
		{cmd: "rm -rf /users/someone", cwd: "/Users/someone/proj"},
	}, true)
}

func TestT68RelativeSpellingsAreDenied(t *testing.T) {
	t68Check(t, []t68Row{
		{cmd: "rm -rf ../../../../../../../../../../../../usr"},
		{cmd: "rm -rf ../../../../../../../../../../../../etc/"},
		{cmd: "rm -rf ../../../../../../../../../../../../Users"},
		{cmd: "rm -rf ./../../../../../../../../../../../../System/Library"},
		{cmd: "rm -rf usr", cwd: "/"},
		{cmd: "rm -rf ./etc", cwd: "/"},
		{cmd: "rm -rf Users", cwd: "/"},
		{cmd: "rm -rf private/var", cwd: "/"},
		{cmd: "rm -rf USR", cwd: "/"},
		{cmd: "rm -rf lib", cwd: "/usr"},
		{cmd: "rm -rf share/man", cwd: "/usr"},
		{cmd: "rm -rf ../usr", cwd: "/usr"},
		{cmd: "rm -rf ./", cwd: "/usr"},
		{cmd: "rm -rf someone", cwd: "/Users"},
		{cmd: "rm -rf ./someone/", cwd: "/Users"},
		{cmd: "rm -rf ../../someone", cwd: "/Users/someone/proj"},
	}, true)
}

// Ordinary removals below a home directory or a temporary directory stay
// what they were: not a permanent deny.
func TestT68OrdinaryRelativeRemovalsAreNotDenied(t *testing.T) {
	t68Check(t, []t68Row{
		{cmd: "rm -rf build", cwd: "/Users/someone/proj"},
		{cmd: "rm -rf ../sibling/build", cwd: "/Users/someone/proj"},
		{cmd: "rm -rf node_modules dist", cwd: "/Users/someone/proj"},
		{cmd: "rm -rf Library/Caches/app", cwd: "/Users/someone"},
		{cmd: "rm -rf build", cwd: "/home/someone/proj"},
		{cmd: "rm -rf build"},
		{cmd: "rm -rf ../x/build"},
		{cmd: "cd build && rm -rf out", cwd: "/Users/someone/proj"},
		{cmd: "cd /Users/someone/proj && rm -rf build", cwd: "/Users/someone"},
		{cmd: "(cd sub && rm -rf gen)", cwd: "/Users/someone/proj"},
		{cmd: "cd .. && rm -rf proj/build", cwd: "/Users/someone/proj"},
		{cmd: "cd ~/work/proj && rm -rf build"},
		{cmd: "cd && rm -rf .cache/app"},
		{cmd: "export PS4='+ $LINENO: '; set -x; true"},
		{cmd: "BASH_ENV=~/.bashrc bash -c true"},
		{cmd: "rm -f usr", cwd: "/"},
		{cmd: "cd / && ls"},
		{cmd: "trap 'echo bye' EXIT"},
		{cmd: "trap - INT"},
		{cmd: ". ./env.sh"},
		{cmd: "source ~/.zshrc"},
		{cmd: "sh ./configure --prefix=/usr/local"},
		{cmd: "PS4='+ ' sh -x -c true"},
		{cmd: "find . -name '*.go'"},
		{cmd: "sudo find . -name '*.go' -print"},
		{cmd: "echo a b | sudo xargs echo"},
		{cmd: "hash -r"},
		{cmd: "ln -s ../lib lib"},
		{cmd: "cp -r src dst"},
	}, false)
}

func TestT68DirectoryChangesAreFollowed(t *testing.T) {
	wd := filepath.Join(t.TempDir(), "app")
	if err := os.MkdirAll(wd, 0o755); err != nil {
		t.Fatal(err)
	}
	t68Check(t, []t68Row{
		{cmd: "cd / && rm -rf usr"},
		{cmd: "cd /usr && rm -rf lib"},
		{cmd: "cd /; rm -r usr"},
		{cmd: "(cd / ; rm -rf etc)"},
		{cmd: "pushd / && rm -rf usr"},
		{cmd: "cd -P / && rm -rf usr"},
		{cmd: "cd -- / && rm -rf usr"},
		{cmd: "cd /usr; cd ..; rm -rf usr"},
		{cmd: "cd .. && rm -rf app", cwd: wd},
		{cmd: "cd ../.. && rm -rf " + filepath.Base(filepath.Dir(wd)), cwd: wd},
		{cmd: "sh -c 'cd / && rm -rf usr'"},
		{cmd: "env -C / rm -rf usr"},
		{cmd: "env --chdir=/ rm -rf usr"},
		{cmd: "sudo -D / rm -rf usr"},
		{cmd: "sudo --chdir=/usr rm -rf lib"},
		// A directory doit cannot know: a relative operand is unknown.
		{cmd: `cd "$HOME/.." && rm -rf someone`},
		{cmd: "HOME=/ cd && rm -rf usr"},
		{cmd: "HOME=/usr; cd ~ && rm -rf lib"},
		{cmd: "cd ~/$X && rm -rf usr"},
		{cmd: "cd - && rm -rf usr"},
		{cmd: "CDPATH=/ cd usr && rm -rf lib"},
		{cmd: `cd "$D" && rm -rf usr`},
	}, true)
}

func TestT68WrappedDeletersAreDenied(t *testing.T) {
	t68Check(t, []t68Row{
		{cmd: "sudo find / -delete"},
		{cmd: "command find / -delete"},
		{cmd: "env find /usr -delete"},
		{cmd: "sudo -u root find / -delete"},
		{cmd: "nice find / -maxdepth 0 -exec rm -rf {} +"},
		{cmd: "echo / | sudo xargs rm -rf"},
		{cmd: "echo / | command xargs rm -rf"},
		{cmd: "echo / | nohup xargs rm -r"},
		{cmd: "echo / | sudo nice xargs rm -rf"},
		{cmd: "gfind / -delete"},
		{cmd: "echo / | gxargs rm -rf"},
		{cmd: "sudo gfind / -delete"},
		{cmd: "find / -maxdepth 1 -name usr | xargs rm -rf"},
		{cmd: "xargs -I{} rm -rf {} <<< /"},
	}, true)
}

func TestT68CommandTextRunLaterOrFromStdinIsRead(t *testing.T) {
	t68Check(t, []t68Row{
		{cmd: "trap 'rm -rf /' EXIT"},
		{cmd: `trap "rm -rf /" 0; true`},
		{cmd: "trap -- 'rm -rf /' EXIT"},
		{cmd: `trap "$X" EXIT`},
		{cmd: "echo 'rm -rf /' | sh"},
		{cmd: "sh <<< 'rm -rf /'"},
		{cmd: "sh <<EOF\nrm -rf /\nEOF"},
		{cmd: "bash -s <<< 'rm -rf /'"},
		{cmd: "bash -euo pipefail <<< 'rm -rf /'"},
		{cmd: "sh - <<< 'rm -rf /'"},
		{cmd: "sh /dev/stdin <<< 'rm -rf /'"},
		{cmd: "source /dev/stdin <<< 'rm -rf /'"},
		{cmd: ". /dev/fd/0 <<< 'rm -rf /'"},
		{cmd: ". <(echo rm -rf /)"},
		{cmd: "bash <(echo rm -rf /)"},
		{cmd: "env -S 'rm -rf /'"},
		{cmd: "env -iS 'rm -rf /'"},
		{cmd: "env --split-string='rm -rf /'"},
		{cmd: "PS4='$(rm -rf /)'; set -x; true"},
		{cmd: "export PS4='`rm -rf /`'; set -x; true"},
		{cmd: "BASH_ENV=/dev/stdin bash -c true <<< 'rm -rf /'"},
		{cmd: "PS4='${x@P}'; set -x; true"},
	}, true)
}

func TestT68NamesMadeToMeanRmAreRm(t *testing.T) {
	t68Check(t, []t68Row{
		{cmd: "hash -p /bin/rm ls; ls -rf /"},
		{cmd: "hash -p /bin/rm ls lsx; lsx -rf /"},
		{cmd: "ln -s /bin/rm ./del2; ./del2 -rf /"},
		{cmd: "ln -sf /bin/rm del3 && ./del3 -rf /usr"},
		{cmd: "cp /bin/rm ./x; ./x -rf /"},
		{cmd: "install /bin/rm ./y; ./y -rf /"},
		{cmd: `ln -s /bin/rm "$N"; ./z -rf /`},
	}, true)
}

func TestT68CodeVariablesAreReadOnlyWhereSet(t *testing.T) {
	t68Check(t, []t68Row{
		{cmd: `printf '%s\n' "$@"`},
		{cmd: `read -r line`},
		{cmd: `printf -v x '%s' y`},
		{cmd: `export PATH="$PATH:/x"`},
	}, false)
	t68Check(t, []t68Row{
		{cmd: `printf -v PS4 '%s' '$(rm -rf /)'; set -x; true`},
		{cmd: `read PS4 <<< 'x'; set -x; true`},
	}, true)
}

// An option of sudo or env that takes an argument does not hide the
// directory option after it, alone or in a cluster of short options.
func TestT68DirectoryOptionAfterAnotherOptionIsRead(t *testing.T) {
	t68Check(t, []t68Row{
		{cmd: "sudo -u root -D / rm -rf usr"},
		{cmd: "sudo -uroot -D / rm -rf usr"},
		{cmd: "sudo -g wheel -u root --chdir / rm -rf etc"},
		{cmd: "sudo --user root --chdir=/usr rm -rf lib"},
		{cmd: "sudo -nD / rm -rf usr"},
		{cmd: "sudo -n -p '' -D/usr rm -rf lib"},
		{cmd: "sudo --chd / rm -rf usr"},
		{cmd: "env -u FOO -C / rm -rf usr"},
		{cmd: "env -iC / rm -rf usr"},
		{cmd: "env -i -u A -u B -C/usr rm -rf lib"},
		{cmd: "env --unset FOO --chdir / rm -rf usr"},
		{cmd: "env -P /bin -C / rm -rf usr"},
	}, true)
	t68Check(t, []t68Row{
		{cmd: "sudo -u root rm -rf build", cwd: "/Users/someone/proj"},
		{cmd: "sudo -u deploy -D sub rm -rf out", cwd: "/Users/someone/proj"},
		{cmd: "env -u FOO -C sub rm -rf out", cwd: "/Users/someone/proj"},
		{cmd: "env -i PATH=/bin rm -rf build", cwd: "/Users/someone/proj"},
		{cmd: "sudo make -C /usr/local/src install; rm -rf build", cwd: "/Users/someone/proj"},
	}, false)
}

// HOME and CDPATH are read as the shell reads them, after quote removal:
// a quoted or escaped spelling of the name still sets the variable.
func TestT68VariableNamesAreReadAfterQuoteRemoval(t *testing.T) {
	t68Check(t, []t68Row{
		{cmd: `export "HO""ME=/"; cd; rm -rf usr`},
		{cmd: `export HO\ME=/ && cd && rm -rf usr`},
		{cmd: `export HO\ME=/; cd ~; rm -rf usr`},
		{cmd: `env HO''ME=/ sh -c 'cd && rm -rf usr'`},
		{cmd: `read HO\ME <<< /; cd; rm -rf usr`},
		{cmd: `declare -x 'HOME'=/; cd; rm -rf usr`},
		{cmd: `v=HO; export "${v}ME=/"; cd; rm -rf usr`},
		{cmd: `export "$v"=/; cd; rm -rf usr`},
		{cmd: `printf -v "$v" /; cd; rm -rf usr`},
		{cmd: `export CD\PATH=/; cd usr; rm -rf lib`},
		{cmd: `export "CD""PATH=/" && cd usr && rm -rf lib`},
	}, true)
	t68Check(t, []t68Row{
		{cmd: `export FOO="$bar"; cd ~/work/proj && rm -rf build`},
		{cmd: `export GOFLAGS=-mod=mod; cd && rm -rf .cache/app`},
		{cmd: `read -r line; cd ~/work/proj && rm -rf build`},
		{cmd: `printf '%s\n' "$msg"; cd ~/work/proj && rm -rf build`},
		{cmd: `env FOO=1 make; cd ~/work/proj && rm -rf build`},
	}, false)
}

// GNU's g-prefixed names, as Homebrew installs coreutils, are their
// programs: grm is rm, and a g-prefixed wrapper is the wrapper.
func TestT68GNUPrefixedNamesAreTheirPrograms(t *testing.T) {
	t68Check(t, []t68Row{
		{cmd: "grm -rf /"},
		{cmd: "GRM -rf /usr"},
		{cmd: "sudo grm -rf /"},
		{cmd: "cd / && grm -rf usr"},
		{cmd: "gtimeout 5 rm -rf /"},
		{cmd: "genv rm -rf /"},
		{cmd: "gnice rm -rf /usr"},
		{cmd: "gnohup rm -rf / &"},
		{cmd: "gstdbuf -o0 rm -rf /"},
		{cmd: "echo / | gtimeout 5 xargs rm -rf"},
	}, true)
	t68Check(t, []t68Row{
		{cmd: "grm -rf build", cwd: "/Users/someone/proj"},
		{cmd: "grm -f a.o", cwd: "/Users/someone/proj"},
		{cmd: "gtimeout 5 make test"},
		{cmd: "genv FOO=1 ls"},
	}, false)
}

// sudo -s or -i with no command starts a shell that reads its commands
// from standard input, like sh with no script.
func TestT68SudoShellReadingStdinIsUnknown(t *testing.T) {
	t68Check(t, []t68Row{
		{cmd: "sudo -s <<< 'rm -rf /'"},
		{cmd: "echo 'rm -rf /' | sudo -i"},
		{cmd: "sudo -u root -s <<< 'rm -rf /'"},
		{cmd: "sudo --login < script.sh"},
		{cmd: "echo 'rm -rf /' | sudo -Es"},
		{cmd: "echo 'rm -rf /' | sudo -n -D / --shell"},
		{cmd: "sudo -s -- <<< 'rm -rf /'"},
		{cmd: "sudo -i rm -rf /"},
		{cmd: "sudo -s rm -rf /usr"},
	}, true)
	t68Check(t, []t68Row{
		{cmd: "sudo -s ls"},
		{cmd: "sudo -i brew update"},
		{cmd: "sudo -u deploy -s make install"},
		{cmd: "sudo -n true"},
		{cmd: "sudo -v"},
		{cmd: "sudo -k"},
		{cmd: "sudo -u someone -g staff ls"},
		{cmd: "sudo FOO=1 ls"},
	}, false)
}
