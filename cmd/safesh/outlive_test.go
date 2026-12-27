// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

//go:build darwin

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
// new program each time, and a shell a command started.
var loops = map[string]string{
	"redirect each time":  `while :; do echo x >>'DIR/f'; /bin/sleep 0.1; done >/dev/null 2>&1 & echo done`,
	"redirect held open":  `while :; do echo x; /bin/sleep 0.1; done >'DIR/f' 2>/dev/null & echo done`,
	"a program each time": `while :; do /usr/bin/touch "DIR/f$RANDOM$RANDOM"; /bin/sleep 0.1; done >/dev/null 2>&1 & echo done`,
	"a nested shell":      `bash -c 'while :; do echo x >>"DIR/f"; /bin/sleep 0.1; done' >/dev/null 2>&1 & echo done`,
}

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
	}
	grant(all)
	for name, command := range loops {
		if res := runToFile(t, r, strings.ReplaceAll(command, "DIR", dirs[name])); res.status != 0 || res.output != "done\n" {
			t.Fatalf("%s: status %d, output %q", name, res.status, res.output)
		}
	}
	for name, dir := range dirs {
		before := written(dir)
		for deadline := time.Now().Add(2 * time.Second); written(dir) <= before+2; time.Sleep(20 * time.Millisecond) {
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
	dirs := startLoops(t, r, func(all []string) { until = openAll(t, r, all, 6*time.Second) })
	time.Sleep(time.Until(until))
	stopped(t, dirs, "after the grant ran out")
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
