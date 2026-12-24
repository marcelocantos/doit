// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The words a shell runs for each generated command come from a real
// /bin/sh only where the operating system contains it (macOS
// sandbox-exec). The traces it gave for the default seed are recorded
// under testdata, and everywhere else, CI included, the property runs on
// that recording and no shell is started.
//
// After a change to the grammar or the tracer, record again on macOS:
//
//	DOIT_RECORD_TRACES=1 go test -run TestVerdictNeverMorePermissive ./engine

const (
	defaultPropertyN = 400
	recordEnv        = "DOIT_RECORD_TRACES"
)

// recordedCommand is one generated command and what the shell did with it.
type recordedCommand struct {
	Case int `json:"case"`
	// Command is strconv.QuoteToASCII of the command: the grammar makes
	// bytes that are not UTF-8, which JSON would not keep.
	Command string      `json:"command"`
	Invalid bool        `json:"invalid,omitempty"` // sh -n rejected it
	Runs    []tracedRun `json:"runs,omitempty"`
}

// shellWords answers what the shell runs for the i'th generated command.
type shellWords struct {
	dirs     *tracer
	path     string
	live     bool
	record   bool
	recorded []recordedCommand // loaded, or being collected
}

func newShellWords(t *testing.T, seed, n int) *shellWords {
	t.Helper()
	w := &shellWords{
		path:   filepath.Join("testdata", "shell-traces", t.Name()+".jsonl"),
		live:   haveSandbox(),
		record: os.Getenv(recordEnv) != "",
	}
	standard := seed == defaultPropertySeed && n == defaultPropertyN
	if w.record && (!w.live || !standard) {
		t.Fatalf("%s needs sandbox-exec and the default seed and count", recordEnv)
	}
	if w.live {
		w.dirs = newTracer(t)
		return w
	}
	if !standard {
		t.Skip("only the default seed and count are recorded")
	}
	w.dirs = newTraceDirs(t)
	data, err := os.ReadFile(w.path)
	if err != nil {
		t.Fatal(err)
	}
	for line := range strings.Lines(string(data)) {
		var c recordedCommand
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			t.Fatalf("%s: %v", w.path, err)
		}
		w.recorded = append(w.recorded, c)
	}
	return w
}

// places pairs the test's own directories with the names they have in a
// recording. The physical form comes first: on macOS it contains the
// other.
func (w *shellWords) places(t *testing.T) [][2]string {
	return [][2]string{
		{physical(t, w.dirs.work), "@PWORK@"}, {physical(t, w.dirs.home), "@PHOME@"},
		{w.dirs.work, "@WORK@"}, {w.dirs.home, "@HOME@"},
		{physical(t, filepath.Dir(w.dirs.work)), "@PROOT@"}, {filepath.Dir(w.dirs.work), "@ROOT@"},
	}
}

// moved rewrites every path in runs from column from to column to.
func moved(runs []tracedRun, places [][2]string, from, to int) []tracedRun {
	var pairs []string
	for _, p := range places {
		pairs = append(pairs, p[from], p[to])
	}
	r := strings.NewReplacer(pairs...)
	var out []tracedRun
	for _, run := range runs {
		m := tracedRun{Cwd: r.Replace(run.Cwd)}
		for _, a := range run.Argv {
			m.Argv = append(m.Argv, r.Replace(a))
		}
		out = append(out, m)
	}
	return out
}

// of returns the runs for cmd, and whether sh accepts it at all.
func (w *shellWords) of(t *testing.T, i int, cmd string) ([]tracedRun, bool) {
	t.Helper()
	if !w.live {
		if i >= len(w.recorded) || w.recorded[i].Case != i || w.recorded[i].Command != strconv.QuoteToASCII(cmd) {
			t.Fatalf("case %d: %s does not hold %q: the grammar has changed, so record again on macOS", i, w.path, cmd)
		}
		c := w.recorded[i]
		return moved(c.Runs, w.places(t), 1, 0), !c.Invalid
	}
	c := recordedCommand{Case: i, Command: strconv.QuoteToASCII(cmd), Invalid: !w.dirs.syntaxOK(cmd)}
	var runs []tracedRun
	if !c.Invalid {
		if namesARealProgram.MatchString(cmd) {
			t.Fatalf("case %d: the grammar named a real program by path, which the tracer would run: %q", i, cmd)
		}
		runs = w.dirs.trace(t, cmd)
	}
	if w.record {
		c.Runs = moved(runs, w.places(t), 0, 1)
		// Jobs in a pipeline or background finish in any order.
		slices.SortFunc(c.Runs, func(a, b tracedRun) int {
			return slices.Compare(append([]string{a.Cwd}, a.Argv...), append([]string{b.Cwd}, b.Argv...))
		})
		w.recorded = append(w.recorded, c)
	}
	return runs, !c.Invalid
}

// finish writes the recording when one was asked for.
func (w *shellWords) finish(t *testing.T) {
	t.Helper()
	if !w.record || t.Failed() {
		return
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	for _, c := range w.recorded {
		if err := enc.Encode(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(w.path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(w.path, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// The recording is the one this grammar generates. This is what stops it
// going stale unnoticed on a machine that runs the live shell.
func TestRecordedShellTracesMatchTheGrammar(t *testing.T) {
	for _, name := range []string{"TestVerdictNeverMorePermissiveThanShellWords", "TestVerdictNeverMorePermissiveWithProjectSafeCommands"} {
		data, err := os.ReadFile(filepath.Join("testdata", "shell-traces", name+".jsonl"))
		if err != nil {
			t.Fatal(err)
		}
		g := newShellGen(defaultPropertySeed)
		lines := slices.Collect(strings.Lines(string(data)))
		if len(lines) != defaultPropertyN {
			t.Fatalf("%s: %d commands recorded, want %d", name, len(lines), defaultPropertyN)
		}
		for i, line := range lines {
			var c recordedCommand
			if err := json.Unmarshal([]byte(line), &c); err != nil {
				t.Fatal(err)
			}
			g.heredocs = nil
			if want := strconv.QuoteToASCII(g.script(0)); c.Command != want {
				t.Fatalf("%s case %d: recorded %s, the grammar now says %s: record again on macOS", name, i, c.Command, want)
			}
		}
	}
}
