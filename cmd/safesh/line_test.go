// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

//go:build darwin

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/marcelocantos/doit/internal/safesh"
)

// lineRun is one command run the way a harness that sends output to files
// does: it waits for the process, not for the end of its output.
type lineRun struct {
	dir, output string
	status      int
	took        time.Duration
}

func runToFile(t *testing.T, r *rig, command string) lineRun {
	t.Helper()
	dir, err := os.MkdirTemp(r.canary, "line")
	if err != nil {
		t.Fatal(err)
	}
	out, err := os.OpenFile(filepath.Join(dir, "output"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	cmd := exec.Command(filepath.Join(r.bin, safesh.PrefixName), command)
	cmd.Dir, cmd.Env = dir, []string{"PATH=/usr/bin:/bin"}
	cmd.Stdout, cmd.Stderr = out, out
	// Its own group, so that whatever it leaves running can be stopped.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	start := time.Now()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) })
	cmd.Wait()
	took := time.Since(start)
	data, err := os.ReadFile(out.Name())
	if err != nil {
		t.Fatal(err)
	}
	return lineRun{dir: dir, output: string(data), status: cmd.ProcessState.ExitCode(), took: took}
}

// becomes waits for the file in dir to hold want.
func becomes(dir, file, want string) string {
	var data []byte
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if data, _ = os.ReadFile(filepath.Join(dir, file)); string(data) == want {
			break
		}
	}
	return string(data)
}

// The trial's finding: the code inside >(…) runs in safesh, and safesh
// ended without waiting for it, so its output was lost. bash has it by the
// time anything reads it.
func TestASubstitutionsOutputIsCompleteWhenTheLineReturns(t *testing.T) {
	r := newRig(t, "")
	for _, c := range []struct{ command, output, file, content string }{
		{command: `echo hi > >(while read l; do /bin/sleep 0.3; echo "got $l"; done); echo done`, output: "done\ngot hi\n"},
		{command: `echo hi | /usr/bin/tee >(while read l; do /bin/sleep 0.3; echo "got $l" >m; done); echo done`, output: "hi\ndone\n", file: "m", content: "got hi\n"},
		{command: `echo hi > >(/usr/bin/sed s/h/H/ >m); echo done`, output: "done\n", file: "m", content: "Hi\n"},
		{command: `exec > >(while read l; do /bin/sleep 0.3; echo "got $l"; done) 2>&1; echo hi`, output: "got hi\n"},
	} {
		res := runToFile(t, r, c.command)
		if res.status != 0 || res.output != c.output {
			t.Errorf("%s: status %d, output %q, want %q", c.command, res.status, res.output, c.output)
		}
		if c.file != "" {
			// Read at once, as the next command line would.
			if got, _ := os.ReadFile(filepath.Join(res.dir, c.file)); string(got) != c.content {
				t.Errorf("%s: %s holds %q when the line returns, want %q", c.command, c.file, got, c.content)
			}
		}
	}
}

// The same class: whatever else the line leaves running inside safesh is
// finished, and the line does not wait for it, as bash does not.
func TestWhatALineLeavesRunningIsFinished(t *testing.T) {
	r := newRig(t, "")
	// A program the line ends right after asking for is still started.
	res := runToFile(t, r, `/usr/bin/touch m & echo done`)
	for deadline := time.Now().Add(5 * time.Second); !exists(filepath.Join(res.dir, "m")) && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	if !exists(filepath.Join(res.dir, "m")) {
		t.Error("touch m & never started")
	}
	for _, command := range []string{
		`{ /bin/sleep 1; echo late >m; } & echo done`,
		`(/bin/sleep 1; echo late >m) & echo done`,
		`/bin/sleep 1 && echo late >m & echo done`,
		`echo late | { /bin/sleep 1; /bin/cat >m; } & echo done`,
		`f() { /bin/sleep 1; echo late >m; }; f & echo done`,
		`( { /bin/sleep 1; echo late >m; } & ); echo done`,
		`read x < <(echo done; /bin/sleep 1; echo late >m); echo $x`,
		`trap '{ /bin/sleep 1; echo late >m; } &' EXIT; echo done`,
	} {
		res := runToFile(t, r, command)
		if res.status != 0 || res.output != "done\n" || res.took >= time.Second {
			t.Errorf("%s: status %d after %v, output %q", command, res.status, res.took, res.output)
		}
		if got := becomes(res.dir, "m", "late\n"); got != "late\n" {
			t.Errorf("%s: what it left running never finished: m holds %q", command, got)
		}
	}
	// A program that never ends does not hold the line.
	for _, command := range []string{
		`/bin/sleep 30 & echo done`,
		`/bin/sleep 30 > >(/usr/bin/tee log) & echo done`,
		`/usr/bin/head -1 <(echo done; /bin/sleep 30)`,
		`echo done >log; /usr/bin/head -1 <(/usr/bin/tail -f log)`,
	} {
		if res := runToFile(t, r, command); res.status != 0 || res.output != "done\n" || res.took >= 3*time.Second {
			t.Errorf("%s: status %d after %v, output %q", command, res.status, res.took, res.output)
		}
	}
	// Nor, when its output goes elsewhere, a harness that reads to the end.
	start := time.Now()
	for _, command := range []string{
		`/bin/sleep 5 >/dev/null 2>&1 & echo done`,
		`(cd . && /bin/sleep 5) >log 2>&1 & echo done`,
		`/bin/sleep 5 &>log & echo done`,
	} {
		if out, errs, status := runPrefix(r, command); status != 0 || out != "done\n" {
			t.Errorf("%s: status %d, stdout %q\n%s", command, status, out, errs)
		}
	}
	if took := time.Since(start); took >= 4*time.Second {
		t.Errorf("reading three redirected servers' lines to the end took %v", took)
	}
}

// A loop writing to a pipe nobody reads any more ends, as SIGPIPE ends it
// in bash. A process left behind would hold standard error open, so the
// read to the end is also the proof that none is.
func TestALoopIntoAClosedPipeEnds(t *testing.T) {
	r := newRig(t, "")
	for _, c := range []struct{ command, want string }{
		{`while :; do echo y; done | /usr/bin/head -1`, "y\n"},
		{`set -o pipefail; while :; do printf 'y\n'; done | /usr/bin/head -1; echo $?`, "y\n141\n"},
		{`/usr/bin/head -1 <(while :; do echo y; done)`, "y\n"},
		{`echo <(while :; do echo y; done) >/dev/null; echo y`, "y\n"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		cmd := exec.CommandContext(ctx, filepath.Join(r.bin, safesh.PrefixName), c.command)
		cmd.Dir, cmd.Env = r.canary, []string{"PATH=/usr/bin:/bin"}
		cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
		cmd.WaitDelay = time.Second
		var out, errs strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &errs
		if err := cmd.Run(); err != nil || ctx.Err() != nil || out.String() != c.want {
			t.Errorf("%s: %v, stdout %q, want %q\n%s", c.command, err, out.String(), c.want, errs.String())
		}
		if cmd.Process != nil {
			syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		cancel()
	}
}

// The line runs in a second process. Killing the first, as a harness that
// gives up does, stops the line, and a job's refused write is still the
// line's status.
func TestTheSecondProcessIsTheFirstsOwn(t *testing.T) {
	r := newRig(t, "")
	cmd := exec.Command(filepath.Join(r.bin, safesh.PrefixName), `/usr/bin/touch started; /bin/sleep 1; /usr/bin/touch went-on`)
	cmd.Dir, cmd.Env = r.canary, []string{"PATH=/usr/bin:/bin"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	for deadline := time.Now().Add(5 * time.Second); !exists(filepath.Join(r.canary, "started")); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the line never started")
		}
	}
	cmd.Process.Kill()
	cmd.Wait()
	time.Sleep(1500 * time.Millisecond)
	if exists(filepath.Join(r.canary, "went-on")) {
		t.Error("the line went on after the process the harness killed had gone")
	}
	if res := runToFile(t, r, `exit 3`); res.status != 3 {
		t.Errorf("exit 3: status %d\n%s", res.status, res.output)
	}
	forged := filepath.Join(r.owner, "forged.yaml")
	res := runToFile(t, r, `echo x > '`+forged+`' & echo done`)
	if res.status != safesh.RefusedStatus || !strings.Contains(res.output, "REFUSED") {
		t.Errorf("a refused write in a job: status %d\n%s", res.status, res.output)
	}
	if exists(forged) {
		t.Error("a job wrote outside the folders commands may write")
	}
	res = runToFile(t, r, `/usr/bin/touch ran; coproc /bin/cat`)
	if res.status != 2 || !strings.Contains(res.output, "coproc is not supported") || exists(filepath.Join(res.dir, "ran")) {
		t.Errorf("coproc: status %d, something ran: %v\n%s", res.status, exists(filepath.Join(res.dir, "ran")), res.output)
	}
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}
