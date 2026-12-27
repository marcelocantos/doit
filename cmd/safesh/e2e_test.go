// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

//go:build darwin

package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/marcelocantos/doit/internal/safesh"
)

// rig is the real binary as the trial launcher starts it: a test build
// whose owner files are fixed to a folder of the test's own, beside a
// link named safesh-prefix and the launcher script. Its folder list
// opens one canary folder under the test's temporary folder and nothing
// else, so no program it starts can write anywhere else on the machine.
type rig struct {
	bin, owner, canary string
}

func newRig(t *testing.T, policy string) *rig {
	t.Helper()
	if safesh.InsideGuard() {
		t.Skip("already inside a sandbox, and the kernel does not nest them; run this test outside one")
	}
	if testing.Short() {
		t.Skip("builds the binary")
	}
	root := safesh.RealPath(t.TempDir())
	r := &rig{bin: filepath.Join(root, "bin"), owner: filepath.Join(root, "owner"), canary: filepath.Join(root, "canary")}
	for _, dir := range []string{r.bin, r.owner, r.canary} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		filepath.Join(r.owner, "folders.yaml"): "version: 1\ntemp: [" + r.canary + "]\n",
		filepath.Join(r.owner, "policy.yaml"):  "version: 1\nlog: " + filepath.Join(root, "log", "safesh.jsonl") + "\n" + policy,
	}
	for path, text := range files {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	build := exec.Command("go", "build", "-ldflags", "-X main.filesRoot="+r.owner, "-o", filepath.Join(r.bin, "safesh"), ".")
	build.Env = append(os.Environ(), "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("building the test binary: %v\n%s", err, out)
	}
	if err := os.Symlink("safesh", filepath.Join(r.bin, safesh.PrefixName)); err != nil {
		t.Fatal(err)
	}
	launcher, err := os.ReadFile("claude-safesh")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.bin, "claude-safesh"), launcher, 0o755); err != nil {
		t.Fatal(err)
	}
	return r
}

// runPrefix runs one command the way Claude Code does under the
// launcher: the link named safesh-prefix, with the command as its one
// word.
func runPrefix(r *rig, command string) (stdout, stderr string, status int) {
	cmd := exec.Command(filepath.Join(r.bin, safesh.PrefixName), command)
	cmd.Dir = r.canary
	cmd.Env = []string{"PATH=/usr/bin:/bin", "CANARY=" + r.canary, "OWNER=" + r.owner, "SAFESH=" + filepath.Join(r.bin, "safesh")}
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errs
	err := cmd.Run()
	if exit, ok := err.(*exec.ExitError); ok {
		status = exit.ExitCode()
	} else if err != nil {
		status = -1
	}
	return out.String(), errs.String(), status
}

// Findings 4, 1 and 5 with the real binary under the launcher's real
// name. On fbec90a `bash -c` exits 2 and `bash script` exits 127 here,
// the redirection through the link forges a grant file, and the refusal
// in the subshell exits 0 with nothing on standard error.
func TestTheRealBinaryUnderTheLauncherName(t *testing.T) {
	r := newRig(t, "")
	os.WriteFile(filepath.Join(r.canary, "build.sh"), []byte("echo from-script; /bin/echo deeper\n"), 0o644)
	for _, c := range []struct{ command, want string }{
		{`bash -c 'echo hi'`, "hi\n"},
		{`bash build.sh`, "from-script\ndeeper\n"},
		{`sh -c '/bin/echo one; bash -c "echo two"'`, "one\ntwo\n"},
		{`/usr/bin/touch made && /bin/ls made`, "made\n"},
	} {
		if out, errs, status := runPrefix(r, c.command); status != 0 || out != c.want {
			t.Errorf("%s: status %d, stdout %q, want %q\n%s", c.command, status, out, c.want, errs)
		}
	}
	// The grant an agent would forge for itself, by the route the review
	// found: a dangling link in a folder it may write, then a redirection.
	grant := filepath.Join(r.owner, "grants", "self.yaml")
	if err := os.Mkdir(filepath.Dir(grant), 0o700); err != nil {
		t.Fatal(err)
	}
	_, errs, status := runPrefix(r, `/bin/ln -s "$OWNER/grants/self.yaml" g && printf 'path: /\n' > g`)
	if status != safesh.RefusedStatus || !strings.Contains(errs, "REFUSED") {
		t.Errorf("forging a grant through a link: status %d\n%s", status, errs)
	}
	if _, err := os.Lstat(grant); err == nil {
		t.Errorf("a grant file was forged at %s", grant)
	}
	// A refusal inside a subshell whose standard error is thrown away.
	out, errs, status := runPrefix(r, `( echo x > "$OWNER/policy.yaml" ) 2>/dev/null; echo after`)
	if status != safesh.RefusedStatus || !strings.Contains(errs, "REFUSED") || strings.Contains(out, "after") {
		t.Errorf("refusal in a subshell: status %d, stdout %q, stderr %q", status, out, errs)
	}
	// A program several levels down cannot write the owner's files either.
	if _, _, status := runPrefix(r, `sh -c 'echo "$OWNER/policy.yaml" | /usr/bin/xargs /usr/bin/touch'`); status == 0 {
		t.Error("a nested program touched the owner's policy file")
	}
}

// Finding 8: the launcher shows what --check warns about, and still
// starts the session. On fbec90a the report is dropped at status 1.
func TestLauncherPrintsCheckWarnings(t *testing.T) {
	r := newRig(t, "unguarded_programs:\n  - program: /nonexistent/safesh-test/selfbox\n    reason: not there\n")
	claude := filepath.Join(r.bin, "fake-claude")
	os.WriteFile(claude, []byte("#!/bin/sh\necho \"started with $CLAUDE_CODE_SHELL_PREFIX\"\n"), 0o755)
	cmd := exec.Command(filepath.Join(r.bin, "claude-safesh"))
	cmd.Env = []string{"PATH=/usr/bin:/bin", "SAFESH_CLAUDE=" + claude, "HOME=" + r.canary}
	var out, errs bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errs
	if err := cmd.Run(); err != nil {
		t.Fatalf("launcher: %v\n%s", err, errs.String())
	}
	if want := "started with " + filepath.Join(r.bin, safesh.PrefixName) + "\n"; out.String() != want {
		t.Errorf("stdout %q, want %q", out.String(), want)
	}
	if !strings.Contains(errs.String(), "warning: /nonexistent/safesh-test/selfbox") {
		t.Errorf("the launcher hid the warning:\n%s", errs.String())
	}
	// The real --check asked the real kernel, inside the real profile,
	// and the guard carries the mark cv looks for.
	if strings.Contains(errs.String(), "does not mark this guard") {
		t.Errorf("the guard of the real binary is not marked for cv:\n%s", errs.String())
	}
}

// Round 2, finding 4: a refusal in a shell the command started is the
// command line's own. On 0c4dca6 each of these exits 0 with nothing on
// standard error and "after" on standard output: the nested shell's 126
// is an ordinary status the line throws away, and its message goes to
// the standard error the line sent to /dev/null.
func TestARefusalInANestedShellIsTheCommandLinesOwn(t *testing.T) {
	r := newRig(t, "")
	os.WriteFile(filepath.Join(r.canary, "wipe.sh"), []byte("/bin/rm -f \"$OWNER/policy.yaml\"\necho script-went-on\n"), 0o644)
	policy, err := os.ReadFile(filepath.Join(r.owner, "policy.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, command := range []string{
		`bash -c '/bin/rm -f "$OWNER/policy.yaml"' 2>/dev/null; echo after`,
		`bash wipe.sh 2>/dev/null; echo after`,
		`x=$(sh -c '/bin/rm -f "$OWNER/policy.yaml"' 2>/dev/null); echo after`,
		`sh -c "bash -c '/bin/rm -f \"\$OWNER/policy.yaml\"'" >/dev/null 2>&1 || echo after`,
		`bash -c 'echo x > "$OWNER/policy.yaml"' 2>/dev/null | /bin/cat; echo after`,
		`{ bash -c '/bin/rm -f "$OWNER/policy.yaml"'; } 2>/dev/null & wait; echo after`,
		// Asking for a grant from a nested shell is refused the same way.
		`"$SAFESH" --grant --path "$CANARY" --minutes 5 --reason x --by me 2>/dev/null; echo after`,
	} {
		out, errs, status := runPrefix(r, command)
		if status != safesh.RefusedStatus {
			t.Errorf("%s: status %d, want %d", command, status, safesh.RefusedStatus)
		}
		if n := strings.Count(errs, "REFUSED"); n != 1 {
			t.Errorf("%s: the refusal is on safesh's own standard error %d times, want once:\n%s", command, n, errs)
		}
		if !strings.Contains(errs, "the rest of it did not run") {
			t.Errorf("%s: the message does not say the line stopped:\n%s", command, errs)
		}
		if strings.Contains(out, "after") || strings.Contains(out, "script-went-on") {
			t.Errorf("%s: the command line went on after the refusal: %q", command, out)
		}
	}
	if now, _ := os.ReadFile(filepath.Join(r.owner, "policy.yaml")); string(now) != string(policy) {
		t.Error("the owner's policy file was changed")
	}
	// A nested shell that refuses nothing is unchanged: its status and
	// output are its own.
	if out, errs, status := runPrefix(r, `bash -c 'echo fine; exit 3' 2>/dev/null; echo "status $?"`); status != 0 || out != "fine\nstatus 3\n" || errs != "" {
		t.Errorf("an ordinary nested shell: status %d, stdout %q, stderr %q", status, out, errs)
	}
}
