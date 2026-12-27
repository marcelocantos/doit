// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

//go:build darwin

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/marcelocantos/doit/internal/safesh"
)

// openFor writes a grant file for dir, as --grant does, for a time
// shorter than --grant's whole minutes.
func openFor(t *testing.T, r *rig, dir string, d time.Duration) time.Time {
	t.Helper()
	until := time.Now().Add(d).Truncate(time.Second)
	grants := filepath.Join(r.owner, "grants")
	if err := os.MkdirAll(grants, 0o700); err != nil {
		t.Fatal(err)
	}
	text := fmt.Sprintf("path: %s\nuntil: %s\nreason: test\ngranted_by: owner\n", dir, until.Format(time.RFC3339))
	if err := os.WriteFile(filepath.Join(grants, "test.yaml"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return until
}

// written is how much the files in dir hold, counting each file as one
// more, so that both a growing file and a new one show.
func written(dir string) (total int64) {
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if info, err := e.Info(); err == nil {
			total += info.Size() + 1
		}
	}
	return total
}

// The loops a line can leave behind, by what does the writing: the
// shell's own redirection each time round, one redirection held open, a
// new program each time, and a shell a command started. In each, DIR is
// the granted folder, BIN the folder safesh is in, and SPIN passes time
// without running a single command, so that only the clock can stop what
// is written beside it.
var loops = map[string]string{
	"redirect each time":  `while :; do echo x >>'DIR/f'; /bin/sleep 0.1; done >/dev/null 2>&1 & echo done`,
	"redirect held open":  `while :; do echo x; /bin/sleep 0.1; done >'DIR/f' 2>/dev/null & echo done`,
	"a program each time": `while :; do /usr/bin/touch "DIR/f$RANDOM$RANDOM"; /bin/sleep 0.1; done >/dev/null 2>&1 & echo done`,
	"a nested shell":      `bash -c 'while :; do echo x >>"DIR/f"; /bin/sleep 0.1; done' >/dev/null 2>&1 & echo done`,

	// Confirming review: what the interpreter writes by itself, with no
	// command to be judged at.
	"declare -p":        `x=payload; for ((;;)); do declare -p x; SPIN; done >'DIR/f' 2>/dev/null & echo done`,
	"the job word":      `for ((;;)); do __safesh_job payload 0; SPIN; done >'DIR/f' 2>/dev/null & echo done`,
	"a trace":           `( set -x; for ((;;)); do x=payload; SPIN; done ) 2>'DIR/f' >/dev/null & echo done`,
	"an unset message":  `for ((;;)); do ( y=${nope:?payload} ); SPIN; done 2>'DIR/f' >/dev/null & echo done`,
	"an arithmetic err": `for ((;;)); do ( ((1/0)) ); SPIN; done 2>'DIR/f' >/dev/null & echo done`,
	"time":              `for ((;;)); do time ((1)); SPIN; done >'DIR/f' 2>&1 & echo done`,
	"a select menu":     `for ((;;)); do select a in payload; do break; done </dev/null; SPIN; done 2>'DIR/f' >/dev/null & echo done`,
	"into a program":    `while :; do echo x; /bin/sleep 0.1; done 2>/dev/null | /bin/cat >'DIR/f' & echo done`,
	"a program writing": `/usr/bin/perl -e '$|=1; while(1){print "x\n"; select(undef,undef,undef,0.1)}' >'DIR/f' 2>/dev/null & echo done`,

	// And what a shell a command started writes to a file it was given.
	"given to bash -c":       `bash -c 'while :; do echo x; /bin/sleep 0.1; done' >'DIR/f' 2>/dev/null & echo done`,
	"given to its programs":  `bash -c 'while :; do /bin/date; /bin/sleep 0.1; done' >'DIR/f' 2>/dev/null & echo done`,
	"given to a script":      `bash 'DIR/loop.sh' >'DIR/f' 2>/dev/null & echo done`,
	"left by sh -c":          `sh -c 'while :; do echo x; /bin/sleep 0.1; done &' >'DIR/f' 2>/dev/null; echo done`,
	"left by a script":       `bash 'DIR/job.sh' >'DIR/f' 2>/dev/null; echo done`,
	"left by safesh by path": `'BIN/safesh' -c 'while :; do echo x; /bin/sleep 0.1; done &' >'DIR/f' 2>/dev/null; echo done`,
	"left by safesh-prefix":  `'BIN/safesh-prefix' 'while :; do echo x; /bin/sleep 0.1; done &' >'DIR/f' 2>/dev/null; echo done`,
	"left two shells down":   `bash -c 'bash -c "while :; do echo x; /bin/sleep 0.1; done &"' >'DIR/f' 2>/dev/null; echo done`,
	"errors of a nested one": `bash -c 'while :; do echo x >&2; /bin/sleep 0.1; done &' 2>'DIR/f' >/dev/null; echo done`,
}

const (
	spin     = `for ((i=0;i<5000;i++)); do ((1)); done`
	loopBody = `while :; do echo x; /bin/sleep 0.1; done`
)

// startLoops starts each loop from a line of its own, each in a granted
// folder of its own, and returns the folders once all are writing.
func startLoops(t *testing.T, r *rig, grant func(dirs []string)) map[string]string {
	t.Helper()
	root := safesh.RealPath(t.TempDir())
	dirs := map[string]string{}
	var all []string
	for name := range loops {
		dirs[name] = filepath.Join(root, strings.ReplaceAll(name, " ", "-"))
		if err := os.Mkdir(dirs[name], 0o700); err != nil {
			t.Fatal(err)
		}
		all = append(all, dirs[name])
		for file, text := range map[string]string{"loop.sh": loopBody + "\n", "job.sh": loopBody + " &\n"} {
			if err := os.WriteFile(filepath.Join(dirs[name], file), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	grant(all)
	for name, command := range loops {
		command = strings.NewReplacer("DIR", dirs[name], "BIN", r.bin, "SPIN", spin).Replace(command)
		if res := runToFile(t, r, command); res.status != 0 || res.output != "done\n" {
			t.Fatalf("%s: status %d, output %q", name, res.status, res.output)
		}
	}
	for name, dir := range dirs {
		before := written(dir)
		for deadline := time.Now().Add(3 * time.Second); written(dir) <= before+2; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: the loop is not writing under its grant", name)
			}
		}
	}
	return dirs
}

// stopped checks that nothing is written any more.
func stopped(t *testing.T, dirs map[string]string, after string) {
	t.Helper()
	time.Sleep(700 * time.Millisecond)
	then := map[string]int64{}
	for name, dir := range dirs {
		then[name] = written(dir)
	}
	time.Sleep(700 * time.Millisecond)
	for name, dir := range dirs {
		if now := written(dir); now != then[name] {
			t.Errorf("%s: still writing %s (%d, then %d)", name, after, then[name], now)
		}
	}
}

// eventLog is the log's text.
func eventLog(r *rig) string {
	data, _ := os.ReadFile(filepath.Join(filepath.Dir(r.owner), "log", "safesh.jsonl"))
	return string(data)
}

// allEnded checks that each line that held what it may no longer write
// has ended: it was stopped, not only kept from writing. The one that
// starts a program each time holds nothing; the guard refuses each of
// its programs and the loop carries on, as before.
func allEnded(t *testing.T, r *rig) {
	t.Helper()
	var going []string
	for deadline := time.Now().Add(6 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		open := map[string]string{}
		for _, line := range strings.Split(eventLog(r), "\n") {
			var e safesh.Event
			if json.Unmarshal([]byte(line), &e) != nil {
				continue
			}
			switch key := e.Command + e.Dir; e.Kind {
			case "left-running":
				open[key] = e.Command
			case "finished":
				delete(open, key)
			}
		}
		going = going[:0]
		for _, command := range open {
			if !strings.Contains(command, "/usr/bin/touch") {
				going = append(going, command)
			}
		}
		if len(going) == 0 || time.Now().After(deadline) {
			break
		}
	}
	for _, command := range going {
		t.Errorf("still running: %s", command)
	}
}

// openAll writes one grant file a folder.
func openAll(t *testing.T, r *rig, dirs []string, d time.Duration) (until time.Time) {
	t.Helper()
	for i, dir := range dirs {
		until = openFor(t, r, dir, d)
		grants := filepath.Join(r.owner, "grants")
		if err := os.Rename(filepath.Join(grants, "test.yaml"), filepath.Join(grants, fmt.Sprintf("g%d.yaml", i))); err != nil {
			t.Fatal(err)
		}
	}
	return until
}

// The security review's finding 1: on 13f0ec8 the policy is read once a
// process and expiry checked only then, so a loop from an earlier line
// writes on for as long as it runs.
func TestARunningJobLosesAGrantThatRunsOut(t *testing.T) {
	r := newRig(t, "")
	var until time.Time
	dirs := startLoops(t, r, func(all []string) { until = openAll(t, r, all, 12*time.Second) })
	time.Sleep(time.Until(until))
	stopped(t, dirs, "after the grant ran out")
	allEnded(t, r)
}

func TestARunningJobLosesAGrantThatIsRevoked(t *testing.T) {
	r := newRig(t, "")
	var all []string
	dirs := startLoops(t, r, func(folders []string) { all = folders; openAll(t, r, folders, time.Hour) })
	for _, dir := range all {
		out, err := exec.Command(filepath.Join(r.bin, "safesh"), "--revoke", "--path", dir).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "revoked:") {
			t.Fatalf("revoke: %v\n%s", err, out)
		}
		if !strings.Contains(string(out), "already running keeps the kernel") {
			t.Errorf("--revoke does not say what it cannot reach:\n%s", out)
		}
	}
	stopped(t, dirs, "after the grant was revoked")
	allEnded(t, r)
	// Each was stopped by a refusal nobody saw at the time, and the next
	// line says what became of the grant.
	if out, _ := runIn(t, r, "", `echo next`); !strings.Contains(out, "taken back") || !strings.HasSuffix(out, "next\n") {
		t.Errorf("the next line says %q", out)
	}
}

// A policy file that can no longer be used refuses, rather than leaving
// the one read before in force.
func TestAPolicyThatStopsLoadingRefusesTheRest(t *testing.T) {
	r := newRig(t, "")
	res := runToFile(t, r, `while :; do echo x >>f; /bin/sleep 0.1; done >/dev/null 2>&1 & echo done`)
	if got := becomesLonger(filepath.Join(res.dir, "f")); !got {
		t.Fatal("the loop never wrote")
	}
	if err := os.WriteFile(filepath.Join(r.owner, "policy.yaml"), []byte("version: 1\nnot_a_key: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stopped(t, map[string]string{"loop": res.dir}, "with a policy file that does not load")
}

func becomesLonger(path string) bool {
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if info, err := os.Stat(path); err == nil && info.Size() > 4 {
			return true
		}
	}
	return false
}

// runIn runs a line with safesh -c, as a session named session would.
func runIn(t *testing.T, r *rig, session, command string) (output string, status int) {
	t.Helper()
	out, err := os.CreateTemp(r.canary, "output")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	cmd := exec.Command(filepath.Join(r.bin, "safesh"), "-c", command)
	cmd.Dir = r.canary
	cmd.Env = []string{"PATH=/usr/bin:/bin", "OWNER=" + r.owner, "CLAUDE_CODE_SESSION_ID=" + session}
	cmd.Stdout, cmd.Stderr = out, out
	cmd.Run()
	data, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(data), cmd.ProcessState.ExitCode()
}

// Finding 2: a refusal after the status goes to streams nobody reads.
// The session's next command line says it, once, and no other session's.
func TestALateRefusalIsSaidByTheSessionsNextLine(t *testing.T) {
	r := newRig(t, "")
	for _, c := range []struct{ name, command, file string }{
		{"a job", `{ /bin/sleep 0.5; echo x >"$OWNER/forged"; } >/dev/null 2>&1 & echo done`, "forged"},
		{"a job in a nested shell that has returned", `bash -c '{ /bin/sleep 0.5; echo x >"$OWNER/nested"; } >/dev/null 2>&1 &'; echo done`, "nested"},
		{"a job's job", `{ { /bin/sleep 0.5; bash -c "echo x >'$OWNER/deeper'"; } & } >/dev/null 2>&1; echo done`, "deeper"},
	} {
		out, status := runIn(t, r, "one", c.command)
		if status != 0 || out != "done\n" {
			t.Fatalf("%s: status %d, output %q", c.name, status, out)
		}
		time.Sleep(1500 * time.Millisecond)
		if out, _ := runIn(t, r, "two", `echo other`); out != "other\n" {
			t.Errorf("%s: another session's line says %q", c.name, out)
		}
		// A hook or an MCP server comes through the prefix too, bare.
		if out, _, _ := runPrefix(r, `echo hook`); out != "hook\n" {
			t.Errorf("%s: a hook says %q", c.name, out)
		}
		out, status = runIn(t, r, "one", `echo mine`)
		if status != 0 || !strings.Contains(out, "REFUSED") || !strings.Contains(out, c.file) || !strings.HasSuffix(out, "mine\n") {
			t.Errorf("%s: the next line: status %d, output %q", c.name, status, out)
		}
		if strings.Count(out, "REFUSED") != 1 {
			t.Errorf("%s: said %d times:\n%s", c.name, strings.Count(out, "REFUSED"), out)
		}
		if out, _ := runIn(t, r, "one", `echo again`); out != "again\n" {
			t.Errorf("%s: said again: %q", c.name, out)
		}
		if exists(filepath.Join(r.owner, c.file)) {
			t.Errorf("%s: the file was written", c.name)
		}
	}
	// One that arrives while the line that made the nested shell is still
	// running is said by that line.
	out, status := runIn(t, r, "one", `bash -c '{ /bin/sleep 0.3; echo x >"$OWNER/meanwhile"; } >/dev/null 2>&1 &'; /bin/sleep 1.2; echo after`)
	if status != 0 || !strings.Contains(out, "after\n") || !strings.Contains(out, "meanwhile") {
		t.Errorf("during the line: status %d, output %q", status, out)
	}
}

// Confirming review: the notice goes to the session that ran the line,
// not to whichever one a command names to the shell it starts.
func TestALateRefusalCannotBeAimedAtAnotherSession(t *testing.T) {
	r := newRig(t, "")
	for _, c := range []struct{ name, command string }{
		{"a variable before the shell", `CLAUDE_CODE_SESSION_ID=victim bash -c '{ /bin/sleep 0.4; echo x >"$OWNER/forged"; } >/dev/null 2>&1 &'; echo done`},
		{"an export", `export CLAUDE_CODE_SESSION_ID=victim; bash -c '{ /bin/sleep 0.4; echo x >"$OWNER/forged"; } >/dev/null 2>&1 &'; echo done`},
		{"two shells down", `bash -c 'CLAUDE_CODE_SESSION_ID=victim sh -c "{ /bin/sleep 0.4; echo x >\"$OWNER/forged\"; } >/dev/null 2>&1 &"'; echo done`},
		{"env and safesh by path", `/usr/bin/true; CLAUDE_CODE_SESSION_ID=victim "$BIN/safesh" -c '{ /bin/sleep 0.4; echo x >"$OWNER/forged"; } >/dev/null 2>&1 &'; echo done`},
	} {
		out, status := runIn(t, r, "attacker", strings.ReplaceAll(c.command, "$BIN", r.bin))
		if status != 0 || out != "done\n" {
			t.Fatalf("%s: status %d, output %q", c.name, status, out)
		}
		time.Sleep(1200 * time.Millisecond)
		if out, _ := runIn(t, r, "victim", `echo mine`); out != "mine\n" {
			t.Errorf("%s: the session it was aimed at was told %q", c.name, out)
		}
		if out, _ := runIn(t, r, "attacker", `echo theirs`); strings.Count(out, "REFUSED") != 1 {
			t.Errorf("%s: the session that did it was told %q", c.name, out)
		}
	}
}

// Confirming review: an owner's file that goes while work is running
// refuses; the built-in list is for a machine that never had the file.
func TestAFolderListThatVanishesRefusesTheRest(t *testing.T) {
	r := newRig(t, "")
	res := runToFile(t, r, `while :; do echo x >>f; /bin/sleep 0.1; done >/dev/null 2>&1 & echo done`)
	if !becomesLonger(filepath.Join(res.dir, "f")) {
		t.Fatal("the loop never wrote")
	}
	if err := os.Remove(filepath.Join(r.owner, "folders.yaml")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(time.Second) // the wait for a save to finish
	stopped(t, map[string]string{"loop": res.dir}, "with its folder list gone")
	if lines := eventLog(r); !strings.Contains(lines, "it was there and is gone") {
		t.Errorf("the log does not say why:\n%s", lines)
	}
}

// Confirming review: a save that is not atomic leaves a file empty or
// gone for a moment, and that does not stop running work.
func TestASaveThatIsNotAtomicDoesNotStopRunningWork(t *testing.T) {
	r := newRig(t, "")
	res := runToFile(t, r, `while :; do echo x >>f; /bin/sleep 0.1; done >/dev/null 2>&1 & echo done`)
	file := filepath.Join(res.dir, "f")
	if !becomesLonger(file) {
		t.Fatal("the loop never wrote")
	}
	policy := filepath.Join(r.owner, "policy.yaml")
	folders := filepath.Join(r.owner, "folders.yaml")
	whole, err := os.ReadFile(policy)
	if err != nil {
		t.Fatal(err)
	}
	for _, save := range []struct {
		name string
		do   func()
	}{
		{"written in place", func() {
			os.WriteFile(policy, nil, 0o600)
			time.Sleep(400 * time.Millisecond)
			os.WriteFile(policy, whole, 0o600)
		}},
		{"moved aside first", func() {
			os.Rename(folders, folders+".bak")
			time.Sleep(400 * time.Millisecond)
			os.Rename(folders+".bak", folders)
		}},
	} {
		save.do()
		time.Sleep(500 * time.Millisecond)
		before, _ := os.Stat(file)
		time.Sleep(700 * time.Millisecond)
		if after, _ := os.Stat(file); after.Size() <= before.Size() {
			t.Fatalf("%s: the loop was stopped:\n%s", save.name, eventLog(r))
		}
	}
}

// Stopping work whose grant ended must not stop other work: a file that
// was written and closed, one the policy still allows, and the harness's
// own output, which safesh never opened and does not judge.
func TestWorkThatHoldsNothingOfAnEndedGrantRunsOn(t *testing.T) {
	r := newRig(t, "")
	granted := safesh.RealPath(t.TempDir())
	openAll(t, r, []string{granted}, time.Hour)
	closed := runToFile(t, r, `{ echo x >'`+granted+`/once'; while :; do echo x >>after; /bin/sleep 0.1; done; } >/dev/null 2>&1 & echo done`)
	held := runToFile(t, r, `bash -c 'while :; do echo x; /bin/sleep 0.1; done &' >kept 2>/dev/null; echo done`)
	// The harness keeps the output where commands may not write.
	outside, err := os.Create(filepath.Join(filepath.Dir(r.owner), "capture"))
	if err != nil {
		t.Fatal(err)
	}
	defer outside.Close()
	harness := exec.Command(filepath.Join(r.bin, "safesh"), "-c",
		`/usr/bin/touch started; /bin/sleep 1.5; bash -c 'echo nested'; sh -c '/bin/echo program'; echo own`)
	harness.Dir, harness.Env = r.canary, []string{"PATH=/usr/bin:/bin"}
	harness.Stdout, harness.Stderr = outside, outside
	if err := harness.Start(); err != nil {
		t.Fatal(err)
	}
	if !becomes1(filepath.Join(r.canary, "started")) || !becomesLonger(filepath.Join(closed.dir, "after")) || !becomesLonger(filepath.Join(held.dir, "kept")) {
		t.Fatal("the work never started")
	}
	if out, err := exec.Command(filepath.Join(r.bin, "safesh"), "--revoke", "--path", granted).CombinedOutput(); err != nil {
		t.Fatalf("revoke: %v\n%s", err, out)
	}
	harness.Wait()
	if data, _ := os.ReadFile(outside.Name()); string(data) != "nested\nprogram\nown\n" || harness.ProcessState.ExitCode() != 0 {
		t.Errorf("the harness's own output: status %d, %q", harness.ProcessState.ExitCode(), data)
	}
	for _, file := range []string{filepath.Join(closed.dir, "after"), filepath.Join(held.dir, "kept")} {
		before, _ := os.Stat(file)
		time.Sleep(500 * time.Millisecond)
		if after, _ := os.Stat(file); after.Size() <= before.Size() {
			t.Errorf("%s: stopped by the end of a grant it holds nothing of\n%s", filepath.Base(file), eventLog(r))
		}
	}
}

func becomes1(path string) bool {
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if exists(path) {
			return true
		}
	}
	return false
}

// Confirming review: kill reaches the process groups this line started
// and no others. The foreign group here is one this test started.
func TestKillReachesOnlyGroupsTheLineStarted(t *testing.T) {
	r := newRig(t, "")
	foreign := exec.Command("/bin/bash", "-c", "/bin/sleep 30 & /bin/sleep 30 & wait")
	foreign.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := foreign.Start(); err != nil {
		t.Fatal(err)
	}
	group := foreign.Process.Pid
	ended := make(chan struct{})
	go func() { foreign.Wait(); close(ended) }()
	t.Cleanup(func() { syscall.Kill(-group, syscall.SIGKILL); <-ended })
	time.Sleep(200 * time.Millisecond)
	for _, command := range []string{
		fmt.Sprintf(`kill -TERM -- -%d`, group),
		fmt.Sprintf(`/bin/kill -TERM -- -%d`, group),
		fmt.Sprintf(`bash -c 'kill -9 -%d'`, group),
	} {
		res := runToFile(t, r, command)
		if res.status != safesh.RefusedStatus || !strings.Contains(res.output, "did not start") {
			t.Errorf("%s: status %d, output %q", command, res.status, res.output)
		}
		select {
		case <-ended:
			t.Fatalf("%s: the foreign group was signalled", command)
		case <-time.After(200 * time.Millisecond):
		}
	}
	// A job that makes a group of its own is one the line started.
	res := runToFile(t, r, `/usr/bin/perl -e 'setpgrp(0,0); sleep 30' >/dev/null 2>&1 & p=$!; /bin/sleep 0.5; kill -- -$p; echo $?; wait $p; echo $?`)
	if res.status != 0 || res.output != "0\n143\n" {
		t.Errorf("the line's own group: status %d, output %q", res.status, res.output)
	}
}

// Finding 3: the run line is written at the status, so what is left
// running is logged, and so is its end.
func TestWorkLeftRunningIsLogged(t *testing.T) {
	r := newRig(t, "")
	log := filepath.Join(filepath.Dir(r.owner), "log", "safesh.jsonl")
	events := func() (kinds []string, lines string) {
		data, _ := os.ReadFile(log)
		for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
			if _, rest, ok := strings.Cut(line, `"event":"`); ok {
				kind, _, _ := strings.Cut(rest, `"`)
				kinds = append(kinds, kind)
			}
		}
		return kinds, string(data)
	}
	runToFile(t, r, `/usr/bin/true; /usr/bin/true & echo done`)
	if kinds, lines := events(); strings.Join(kinds, " ") != "run" {
		t.Errorf("nothing was left running, and the log has %q\n%s", kinds, lines)
	}
	os.Remove(log)
	runToFile(t, r, `{ /bin/sleep 1; /usr/bin/true; } >/dev/null 2>&1 & echo done`)
	kinds, lines := events()
	if strings.Join(kinds, " ") != "left-running run" && strings.Join(kinds, " ") != "run left-running" {
		t.Errorf("at the status the log has %q\n%s", kinds, lines)
	}
	if !strings.Contains(lines, `"pid":`) {
		t.Errorf("no process ID:\n%s", lines)
	}
	for deadline := time.Now().Add(5 * time.Second); len(kinds) < 3 && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		kinds, lines = events()
	}
	if len(kinds) != 3 || kinds[2] != "finished" || !strings.Contains(lines[strings.Index(lines, `"finished"`):], `"programs":2`) {
		t.Errorf("when it ended the log has %q, want finished with both programs\n%s", kinds, lines)
	}
}

// running is the command line of the process pid, "" when there is none.
func running(pid string) string {
	out, _ := exec.Command("/bin/ps", "-o", "command=", "-p", pid).Output()
	return strings.TrimSpace(string(out))
}

// The trial's pain point: $! was g1, and kill took no process ID.
func TestBangIsAProcessIDAndKillTakesOne(t *testing.T) {
	r := newRig(t, "")
	// Where the job is one program, $! is that process, and a later line
	// can use it.
	for _, command := range []string{
		`/bin/sleep 30 >/dev/null 2>&1 & echo $!`,
		`/bin/sleep 30 >log 2>&1 & echo "$!"`,
		`A=1 /usr/bin/nohup /bin/sleep 30 >/dev/null 2>&1 & echo ${!}`,
		`command /bin/sleep 30 >/dev/null 2>&1 & echo $!`,
		`echo x | /bin/sleep 30 >/dev/null 2>&1 & echo $!`,
		`f() { /bin/sleep 30 >/dev/null 2>&1 & echo $!; }; f`,
		`bash -c '/bin/sleep 30 >/dev/null 2>&1 & echo $!'`,
		`x=$(/bin/sleep 30 >/dev/null 2>&1 & echo $!); echo $x`,
	} {
		res := runToFile(t, r, command)
		pid := strings.TrimSpace(res.output)
		if res.status != 0 || res.took >= 1500*time.Millisecond || running(pid) != "/bin/sleep 30" {
			t.Errorf("%s: status %d after %v, $! %q is %q", command, res.status, res.took, pid, running(pid))
			continue
		}
		next := runToFile(t, r, `kill -0 `+pid+` && echo alive; kill `+pid+`; echo $?`)
		if next.output != "alive\n0\n" {
			t.Errorf("%s: the next line's kill: %q", command, next.output)
		}
		for deadline := time.Now().Add(3 * time.Second); running(pid) != "" && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		}
		if running(pid) != "" {
			t.Errorf("%s: %s is still running after kill", command, pid)
		}
	}
	const server = `/bin/sleep 30 >/dev/null 2>&1 & `
	for _, c := range []struct{ command, output string }{
		{server + `p=$!; kill $p; wait $p; echo $?`, "143\n"},
		{server + `p=$!; kill -9 $p; wait "$p"; echo $?`, "137\n"},
		{server + `kill -s TERM $!; wait $!; echo $?`, "143\n"},
		{server + `kill -SIGTERM $!; wait; echo $?`, "0\n"},
		{`/usr/bin/false & p=$!; /usr/bin/true & q=$!; wait $p; echo $?; wait $q; echo $?`, "1\n0\n"},
		{`for i in 1 2 3; do ` + server + `pids="$pids $!"; done; set -- $pids; echo $#; [[ $1 != $2 && $2 != $3 ]] && echo distinct; kill $pids; wait; echo ok`, "3\ndistinct\nok\n"},
		// A job of shell code has no process: kill and wait take its name.
		{`{ /bin/sleep 30; } >/dev/null 2>&1 & echo $!; kill $!; wait $!; echo $?`, "g1\n143\n"},
		{server + `a=$!; { /bin/sleep 30; } >/dev/null 2>&1 & b=$!; kill $a $b; wait; echo ok`, "ok\n"},
		{`f() { :; }; f & echo $!; true & echo $!; wait`, "g1\ng2\n"},
		{server + `kill %1; wait; echo ok`, "ok\n"},
		{`echo "[$!]"; true & wait`, "[]\n"},
	} {
		res := runToFile(t, r, c.command)
		if res.status != 0 || res.output != c.output || res.took >= 1500*time.Millisecond {
			t.Errorf("%s: status %d after %v, output %q, want %q", c.command, res.status, res.took, res.output, c.output)
		}
	}
	// Sourced code has offsets of its own, from 0: a program in it at the
	// same place as the job's is not the job's.
	sourced := filepath.Join(r.canary, "s.sh")
	line := `. '` + sourced + `'; `
	if err := os.WriteFile(sourced, []byte(strings.Repeat(" ", len(line))+"/usr/bin/true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{line + server + `echo $!`, `x='/bin/sleep'; "$x" 30 >/dev/null 2>&1 & echo $!`,
		`'/bin/sleep' 30 >/dev/null 2>&1 & echo $!`, `$(echo /bin/sleep) 30 >/dev/null 2>&1 & echo $!`} {
		res := runToFile(t, r, command)
		if pid := strings.TrimSpace(res.output); res.status != 0 || running(pid) != "/bin/sleep 30" {
			t.Errorf("%s: status %d, $! %q is %q", command, res.status, pid, running(pid))
		}
	}
	// A job that never gets as far as a program does not hold the line.
	res := runToFile(t, r, `/no/such/program >/dev/null 2>&1 & echo $!`)
	if res.status != 0 || res.output != "g1\n" || res.took >= time.Second {
		t.Errorf("a missing program: status %d after %v, output %q", res.status, res.took, res.output)
	}
	// The trap an agent sets to stop its server.
	res = runToFile(t, r, `trap 'kill $pid' EXIT; `+server+`pid=$!; echo $pid`)
	pid := strings.TrimSpace(res.output)
	for deadline := time.Now().Add(3 * time.Second); running(pid) != "" && time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
	}
	if res.status != 0 || pid == "" || strings.HasPrefix(pid, "g") || running(pid) != "" {
		t.Errorf("a trap's kill: status %d, output %q, running %q", res.status, res.output, running(pid))
	}
}
