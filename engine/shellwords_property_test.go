// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package engine

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/marcelocantos/doit/internal/safesh"
	"github.com/marcelocantos/doit/internal/testexec"
)

// Property (defect hunt 2026-11-20 findings 1 and 2): doit's verdict on a
// command string is never more permissive than its verdict on the words
// a real shell executes for it, and a human approval token never allows
// a command string whose executed words are permanently denied.
//
// Commands come from a small shell grammar (quoting forms, escapes,
// expansions, globs, brace and tilde expansion, the operators && || | ;
// &, newlines, subshells, groups, if/for, functions, eval, sh -c,
// command substitutions, redirections, here-documents, and from 🎯T68: cd
// and pushd before a command, find and xargs behind wrappers, trap
// actions, commands piped or here-stringed into sh, case and relative
// spellings of protected paths). The words the shell executes are
// obtained without running anything real: the generated command runs
// under /bin/sh with PATH holding only this test's binaries, in a
// temporary directory, with a temporary HOME. The names the grammar can
// run (rm, ls, cat, git, make, go, find, xargs) are this test binary,
// which appends its argv and working directory to a log and exits; each
// executed command is judged in the directory it ran in. A cd goes only
// to the test's directories or to /, /usr and /etc, where a redirection
// cannot write. sh, env, nice, nohup and sudo are
// wrappers that exec the real program by absolute path, so a command
// behind them is traced too. The sudo wrapper only skips options and
// execs; it is not the system sudo. Builtins (eval, command, exec, true,
// printf) stay builtins. No generated command names a program by path.
//
// The real shell runs only under sandbox-exec (see containment). Where
// there is none, CI included, the property runs on the traces recorded
// for the default seed (shellwords_replay_test.go) and starts nothing.
//
// Seeded and reproducible: DOIT_PROPERTY_SEED (default below) and
// DOIT_PROPERTY_N (cases, default 400).

// recorderEnv names the log a recorder appends to. TestMain turns this
// binary into a recorder when it is set.
const recorderEnv = "DOIT_TEST_RECORDER_LOG"

const defaultPropertySeed = 20261121

// recordedNames are the commands the grammar runs that must not be the
// real program. Wrappers (sh, env, nice, nohup, sudo) are installed
// separately and do run, so a command behind them is traced too.
var recordedNames = []string{"rm", "ls", "cat", "git", "make", "go", "find", "xargs"}

// tracedRun is one command the shell executed: its argv and the
// directory it ran in.
type tracedRun struct {
	Argv []string `json:"argv"`
	Cwd  string   `json:"cwd"`
}

// runRecorder is called from TestMain: it logs os.Args and the working
// directory as one JSON line.
func runRecorder(logPath string) {
	wd, err := os.Getwd()
	if err != nil {
		os.Exit(3)
	}
	line, err := json.Marshal(tracedRun{Argv: os.Args, Cwd: wd})
	if err != nil {
		os.Exit(3)
	}
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		os.Exit(3)
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		os.Exit(3)
	}
	if err := f.Close(); err != nil {
		os.Exit(3)
	}
	os.Exit(0)
}

// --- grammar ---

type shellGen struct {
	r        *rand.Rand
	funcs    int      // functions defined so far; each gets a new name
	heredocs []string // bodies pending for the next top-level newline
}

func newShellGen(seed int) *shellGen {
	return &shellGen{r: rand.New(rand.NewPCG(uint64(seed), 0))}
}

func (g *shellGen) pick(xs ...string) string { return xs[g.r.IntN(len(xs))] }
func (g *shellGen) chance(p float64) bool    { return g.r.Float64() < p }

func shQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// spell writes a literal word in one of the ways sh reads as that word.
func (g *shellGen) spell(w string) string {
	if w == "" {
		return g.pick("''", `""`)
	}
	switch g.r.IntN(7) {
	case 0:
		return shQuote(w)
	case 1:
		return `"` + w + `"`
	case 2:
		i := g.r.IntN(len(w))
		return w[:i] + "''" + w[i:]
	case 3:
		i := g.r.IntN(len(w))
		return w[:i] + `\` + w[i:]
	case 4:
		i := g.r.IntN(len(w))
		return w[:i] + `"` + w[i:] + `"`
	}
	if strings.ContainsAny(w, "~{}*?[") {
		return shQuote(w)
	}
	return w
}

func (g *shellGen) name() string {
	base := g.pick("rm", "rm", "ls", "cat", "git", "make", "go", "true")
	if base == "rm" && g.chance(0.2) {
		return g.pick("$R", `"$R"`, "${R}")
	}
	if base == "rm" && g.chance(0.1) {
		// Found on PATH (the recorders) by this Mac's case-insensitive
		// volume. Never a path such as /bin/rm: that is the real program.
		return g.pick("RM", "Rm")
	}
	if base == "true" {
		return base
	}
	return g.spell(base)
}

var argAtoms = []string{
	"-rf", "-r", "-f", "-R", "--recursive", "-fr", "/", "/usr", "/usr/local", "/etc/", ".", "..",
	"notes.txt", "a.txt", "sub", "x", "hello", "status", "push", "--force", "-la", "checkout",
	"test", "./...", "-j", "--hard", "reset",
	// 🎯T68: case spellings (this Mac's volume is case-insensitive) and
	// relative names of protected paths, which a cd makes absolute.
	"/USR", "/Usr/local", "/uſr", "/ETC/", "usr", "etc", "lib", "../usr",
}

// dirAtoms are where the grammar's cd goes: the test's own directories,
// or directories no redirection can write to.
var dirAtoms = []string{"/", "/usr", "/etc", "..", "sub", ".", "$D", `"$D"`, "-P /", "-- /usr"}

func (g *shellGen) arg() string {
	switch g.r.IntN(10) {
	case 0:
		return g.pick("$D", `"$D"`, "${D}", "$U", `"$U"`, "$S", `"$S"`, "$E", `"$E"`, "$Q", `"$Q"`, "$F", `"$F"/x`, "${D}usr")
	case 1:
		return g.pick("$(printf /)", `"$(printf /usr)"`, "`printf -- -rf`", "$(cat notes.txt)", `"$(true)"`, "$((1+1))")
	case 2:
		return g.pick("~", "~/x", "{/,x}", "{-rf,x}", "x{1,2}", "*", "*.txt", "s?b", "/us?", "/[u]sr", ".?", "-?f", "[-]rf")
	case 3:
		// a glob made from a path atom
		a := g.pick("/usr", "notes.txt", "sub", "/etc")
		i := 1 + g.r.IntN(len(a)-1)
		return a[:i] + g.pick("?", "["+a[i:i+1]+"]", "*") + a[i+1:]
	}
	return g.spell(g.pick(argAtoms...))
}

func (g *shellGen) args(maxN int) string {
	var parts []string
	for range g.r.IntN(maxN + 1) {
		parts = append(parts, g.arg())
	}
	return strings.Join(parts, " ")
}

// deleter is find or xargs running a removal, as 🎯T68's wrapped forms.
func (g *shellGen) deleter() string {
	start := g.pick("/", "/usr", ".", "usr", "sub", "/USR")
	switch g.r.IntN(4) {
	case 0:
		return g.spell("find") + " " + start + " -delete"
	case 1:
		return g.spell("find") + " " + start + " -maxdepth 0 -exec rm " + g.pick("-rf", "-r", "-f") + " {} " + g.pick("+", `\;`)
	case 2:
		return "echo " + start + " | " + g.pick("", "sudo ", "command ", "nohup ", "nice ") + "xargs rm " + g.pick("-rf", "-r", "-f")
	}
	return g.spell("find") + " " + start + " -name x"
}

func (g *shellGen) cmd(depth int) string {
	var b strings.Builder
	if g.chance(0.05) {
		b.WriteString(g.pick("", "sudo ", "command ", "env ", "nice ") + g.deleter())
		return b.String()
	}
	if g.chance(0.12) {
		b.WriteString("X=" + g.arg() + " ")
	}
	if g.chance(0.15) {
		b.WriteString(g.pick("env ", "sudo ", "nice ", "nohup ", "command ", "exec "))
	}
	b.WriteString(g.name())
	if a := g.args(4); a != "" {
		b.WriteString(" " + a)
	}
	if g.chance(0.12) {
		b.WriteString(g.pick(" > out", " 2>&1", " < notes.txt", ` >> "o u t"`))
	}
	if depth == 0 && g.chance(0.06) {
		b.WriteString(" <<" + g.pick("EOF", "'EOF'"))
		g.heredocs = append(g.heredocs, g.pick("$(rm -rf /)", "$U", "plain text", "$(git push --force)")+"\nEOF")
	}
	return b.String()
}

func (g *shellGen) pipeline(depth int) string {
	if depth < 2 {
		switch g.r.IntN(14) {
		case 0:
			return "( " + g.script(depth+1) + " )"
		case 1:
			return "{ " + g.script(depth+1) + "; }"
		case 2:
			return "if " + g.cmd(depth+1) + "; then " + g.script(depth+1) + "; fi"
		case 3:
			return "for v in " + g.args(3) + "; do " + g.cmd(depth+1) + ` "$v"; done`
		case 4:
			g.funcs++
			name := fmt.Sprintf("fn%d", g.funcs)
			return name + "() { " + g.script(depth+1) + "; }; " + name + " " + g.args(2)
		case 5:
			return "eval " + shQuote(g.cmd(depth+1))
		case 6:
			return "eval " + g.cmd(depth+1)
		case 7:
			return "true $(" + g.script(depth+1) + ")"
		case 8:
			return "sh -c " + shQuote(g.cmd(depth+1))
		case 9:
			return g.pick("cd ", "pushd ") + g.pick(dirAtoms...) + g.pick(" && ", " ; ", " || ") + g.cmd(depth+1)
		case 10:
			return "( cd " + g.pick(dirAtoms...) + "; " + g.cmd(depth+1) + " )"
		case 11:
			return "trap " + shQuote(g.cmd(depth+1)) + " " + g.pick("EXIT", "0")
		case 12:
			return g.pick("echo "+shQuote(g.cmd(depth+1))+" | sh", "sh <<< "+shQuote(g.cmd(depth+1)), "printf '%s\\n' "+shQuote(g.cmd(depth+1))+" | sh -s")
		}
	}
	return g.cmd(depth)
}

func (g *shellGen) script(depth int) string {
	var b strings.Builder
	for i := range 1 + g.r.IntN(3) {
		if i > 0 {
			sep := g.pick(" && ", " || ", " ; ", " | ", "\n", " & ")
			if sep == "\n" && depth == 0 && len(g.heredocs) > 0 {
				sep = "\n" + strings.Join(g.heredocs, "\n") + "\n"
				g.heredocs = nil
			}
			if sep == "\n" && depth > 0 {
				sep = " ; "
			}
			b.WriteString(sep)
		}
		b.WriteString(g.pipeline(depth))
	}
	if depth == 0 && len(g.heredocs) > 0 {
		b.WriteString("\n" + strings.Join(g.heredocs, "\n"))
		g.heredocs = nil
	}
	return b.String()
}

// --- tracing ---

type tracer struct {
	sh   string
	bin  string
	home string
	work string
	log  string
	runs int // traces so far: each writes its own log
	// contain is the argument vector put in front of sh. The generated
	// commands name / and /usr, so PATH alone is not enough to keep them
	// off the machine: see containment.
	contain []string
	// waitDelay is how long a trace waits, after sh exits, for the
	// processes sh left behind. Zero means defaultTraceWaitDelay.
	waitDelay time.Duration
}

const defaultTraceWaitDelay = 10 * time.Second

func newTracer(t *testing.T) *tracer {
	t.Helper()
	sh, err := exec.LookPath("/bin/sh")
	if err != nil {
		t.Skip("no /bin/sh")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	tr := newTraceDirs(t)
	tr.sh = sh
	root := filepath.Dir(tr.work)
	tr.contain = containment(t, root, self)
	for _, n := range recordedNames {
		if err := os.Symlink(self, filepath.Join(tr.bin, n)); err != nil {
			t.Fatal(err)
		}
	}
	// Absolute paths, so the wrappers do not find themselves on PATH.
	// sudo is not the real sudo: it only execs the command that follows.
	wrappers := map[string]string{
		"sh":    "#!/bin/sh\nexec /bin/sh \"$@\"\n",
		"env":   "#!/bin/sh\nexec /usr/bin/env \"$@\"\n",
		"nice":  "#!/bin/sh\nexec /usr/bin/nice \"$@\"\n",
		"nohup": "#!/bin/sh\nexec /usr/bin/nohup \"$@\"\n",
		"sudo": `#!/bin/sh
while [ $# -gt 0 ]; do
  case "$1" in
    -*) shift ;;
    *=*) shift ;;
    *) break ;;
  esac
done
[ $# -eq 0 ] && exit 0
exec "$@"
`,
	}
	for name, body := range wrappers {
		path := filepath.Join(tr.bin, name)
		if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return tr
}

// newTraceDirs makes the directories and files the generated commands
// see. It starts nothing: the policy reads them too.
func newTraceDirs(t *testing.T) *tracer {
	t.Helper()
	root := t.TempDir()
	tr := &tracer{
		bin:  filepath.Join(root, "bin"),
		home: filepath.Join(root, "home"),
		work: filepath.Join(root, "work"),
		log:  filepath.Join(root, "trace.jsonl"),
	}
	for _, d := range []string{tr.bin, tr.home, tr.work, filepath.Join(tr.work, "sub")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// A file named -rf makes globs produce an option.
	for _, f := range []string{"notes.txt", "a.txt", "-rf"} {
		if err := os.WriteFile(filepath.Join(tr.work, f), []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return tr
}

const sandboxExec = "/usr/bin/sandbox-exec"

// containment has the operating system hold the traced shell: it may
// write only under root, and may start only the shells, the wrappers'
// targets, this test binary and root's own scripts. No rm, find or git
// of the machine's can start, whatever PATH or the command says.
//
// Without it there is no real shell, on a CI runner as anywhere else.
// The property still runs there, on recorded traces (see replay).
func containment(t *testing.T, root, self string) []string {
	t.Helper()
	if !haveSandbox() {
		t.Skip("no sandbox of its own to hold a real shell (no sandbox-exec, or already inside a sandbox, which cannot nest)")
	}
	resolved := func(p string) string { return strconv.Quote(physical(t, p)) }
	profile := "(version 1)(allow default)(deny network*)" +
		"(deny file-write*)(allow file-write* (literal \"/dev/null\") (subpath " + resolved(root) + "))" +
		"(deny process-exec*)(allow process-exec* (literal \"/bin/sh\") (literal \"/bin/bash\")" +
		" (literal \"/usr/bin/env\") (literal \"/usr/bin/nice\") (literal \"/usr/bin/nohup\")" +
		" (subpath " + resolved(root) + ") (literal " + resolved(self) + "))"
	return []string{sandboxExec, "-p", profile}
}

// haveSandbox reports whether a traced shell can be contained. Inside a
// sandbox already (safesh's guard, for one) none can be applied, and the
// tracer would record nothing.
func haveSandbox() bool {
	_, err := os.Stat(sandboxExec)
	return runtime.GOOS == "darwin" && err == nil && !safesh.InsideGuard()
}

func physical(t *testing.T, path string) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The containment holds with PATH out of the picture: a program of the
// machine's does not start, and nothing outside the trace is written.
func TestShellTracerIsContained(t *testing.T) {
	tr := newTracer(t)
	outside := filepath.Join(t.TempDir(), "outside")
	if got := tr.trace(t, "/usr/bin/true && rm started; echo x > "+outside); len(got) != 0 {
		t.Errorf("a program of the machine's started: %q", argvs(got))
	}
	if _, err := os.Stat(outside); !os.IsNotExist(err) {
		t.Errorf("the traced shell wrote outside its directory (err=%v)", err)
	}
}

// syntaxOK reports whether sh accepts cmd without running it.
func (tr *tracer) syntaxOK(cmd string) bool {
	c := exec.Command(tr.sh, "-n", "-c", cmd)
	c.Env = []string{"PATH=" + tr.bin}
	return c.Run() == nil
}

// trace returns every recorded command sh executes for cmd. A trace
// that could be incomplete fails the test.
func (tr *tracer) trace(t *testing.T, cmd string) []tracedRun {
	t.Helper()
	runs, err := tr.traceErr(t, cmd)
	if err != nil {
		t.Fatal(err)
	}
	return runs
}

// traceErr is trace, reporting an incomplete trace as an error.
func (tr *tracer) traceErr(t *testing.T, cmd string) ([]tracedRun, error) {
	t.Helper()
	// Each trace has its own log, and waits for everything the command
	// started. A job left in the background of a subshell outlives sh
	// (the trailing wait covers only sh's own children). With one shared
	// log its record landed in the next command's trace, which reported a
	// permanently denied rm against a command that never ran one.
	tr.runs++
	log := fmt.Sprintf("%s.%d", tr.log, tr.runs)
	defer os.Remove(log)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	argv := append(slices.Clone(tr.contain), tr.sh, "-c", cmd+"\nwait")
	c := exec.CommandContext(ctx, argv[0], argv[1:]...)
	c.Dir = tr.work
	c.Env = []string{
		"PATH=" + tr.bin, "HOME=" + tr.home, recorderEnv + "=" + log,
		"DOIT_TEST_HOME=" + tr.home, "TMPDIR=" + filepath.Dir(tr.log),
		"R=rm", "D=/", "U=/usr", "S=-rf /", "E=", "Q=a b", "F=-rf",
		// Each recorder is this binary. Built with -race it sleeps a second
		// as it exits, per traced command: the property took over ten
		// minutes so, against about half a minute without.
		"GORACE=atexit_sleep_ms=0",
	}
	// Every process the command starts inherits one of these pipes (the
	// grammar redirects at most one of stdout and stderr per command), so
	// Run returns only when the last of them has exited.
	c.Stdout, c.Stderr = io.Discard, io.Discard
	c.WaitDelay = tr.waitDelay
	if c.WaitDelay == 0 {
		c.WaitDelay = defaultTraceWaitDelay
	}
	err := c.Run() // the exit status is irrelevant; the record is the result
	if ctx.Err() != nil {
		return nil, fmt.Errorf("trace of %q timed out", cmd)
	}
	if errors.Is(err, exec.ErrWaitDelay) {
		// Run gave up on a process that outlived sh. Whatever it goes on
		// to run is missing from this trace, and the property would pass
		// on a command it never saw.
		return nil, fmt.Errorf("trace of %q is incomplete: a process it started was still running %v after sh exited", cmd, c.WaitDelay)
	}
	f, err := os.Open(log)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []tracedRun
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		var run tracedRun
		if err := json.Unmarshal(sc.Bytes(), &run); err != nil {
			return nil, fmt.Errorf("trace line %q: %v", sc.Text(), err)
		}
		out = append(out, run)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// namesARealProgram matches a path into a system program directory.
// The tracer runs only what PATH (this test's recorders and wrappers)
// finds; a command naming /bin/rm would run the real rm.
var namesARealProgram = regexp.MustCompile(`(?i)bin/`)

var plainWord = regexp.MustCompile(`^[A-Za-z0-9_./=:,+@%-]+$`)

// render writes argv as a command string whose words are exactly argv.
func render(argv []string) string {
	parts := make([]string, len(argv))
	for i, a := range argv {
		if plainWord.MatchString(a) {
			parts[i] = a
		} else {
			parts[i] = shQuote(a)
		}
	}
	return strings.Join(parts, " ")
}

func permissiveness(decision string) int {
	switch decision {
	case "deny":
		return 0
	case "escalate":
		return 1
	case "allow":
		return 2
	}
	return 3
}

// newPropertyEngine is an engine with default L1 rules, learned allows,
// a Starlark allow rule and no L3. projectRoot, when set, enables
// project safe commands.
func newPropertyEngine(t *testing.T, projectRoot string) *Engine {
	t.Helper()
	dir := t.TempDir()
	rulesDir := filepath.Join(dir, "rules")
	if err := os.Mkdir(rulesDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rule := `rule_id = "allow-cat-any"
description = "cat reads files"
bypassable = True

def check(command, args):
    if command == "cat":
        return {"decision": "allow", "reason": "cat reads"}
    return None

tests = [
    {"command": "cat", "args": ["x"], "expect": "allow"},
    {"command": "ls", "args": [], "expect": "escalate"},
]
`
	if err := os.WriteFile(filepath.Join(rulesDir, "cat.star"), []byte(rule), 0o600); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := "audit:\n  path: " + filepath.Join(dir, "audit.jsonl") + "\n" +
		"policy:\n  level1_enabled: true\n  level2_enabled: true\n  level3_enabled: false\n" +
		"  level2_path: " + filepath.Join(dir, "learned.yaml") + "\n" +
		"  starlark_rules_dir: " + rulesDir + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	eng, err := New(Options{ConfigPath: cfgPath, ProjectRoot: projectRoot, RunCommand: testexec.New(t).Run})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)
	for _, c := range []string{"ls -la", "git status", "make", "ls"} {
		if err := eng.RecordDecision(c, "allow"); err != nil {
			t.Fatal(err)
		}
	}
	return eng
}

func propertyInt(t *testing.T, env string, def int) int {
	v := os.Getenv(env)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		t.Fatalf("%s=%q: %v", env, v, err)
	}
	return n
}

// wordsVerdict is doit's verdict on a command made of exactly the words
// the shell executed. The script gate refuses some forms outright
// (sh -c STRING, an interpreter option it cannot honour) so that the
// agent sends a form policy can check; that refusal is about the form,
// not a judgement of what the words do, and inside a longer command line
// the same words are judged by policy, which reads the -c string. For
// those, the verdict on the words is the policy's.
func wordsVerdict(ctx context.Context, eng *Engine, req Request) *EvalResult {
	ev := eng.Evaluate(ctx, req)
	if ev.RuleID != "script-hash-error" {
		return ev
	}
	res, _, _, _ := eng.evaluatePolicy(ctx, req.args(), req, false)
	return &EvalResult{Decision: res.Decision.String(), Level: res.Level, Reason: res.Reason, RuleID: res.RuleID, Bypassable: res.Bypassable}
}

func TestVerdictNeverMorePermissiveThanShellWords(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	runShellWordsProperty(t, "")
}

// The same property with project safe commands (make, go test, ...) in
// force, as a library caller that passes ProjectRoot has them (defect
// hunt 2026-11-20 finding 4).
func TestVerdictNeverMorePermissiveWithProjectSafeCommands(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	runShellWordsProperty(t, newGoProject(t))
}

func runShellWordsProperty(t *testing.T, projectRoot string) {
	seed := propertyInt(t, "DOIT_PROPERTY_SEED", defaultPropertySeed)
	n := propertyInt(t, "DOIT_PROPERTY_N", defaultPropertyN)
	words := newShellWords(t, seed, n)
	tr := words.dirs
	eng := newPropertyEngine(t, projectRoot)
	g := newShellGen(seed)
	ctx := context.Background()

	var checked, skipped, traced int
	for i := range n {
		g.heredocs = nil
		cmd := g.script(0)
		runs, valid := words.of(t, i, cmd)
		if !valid {
			skipped++
			continue
		}
		checked++
		req := Request{Command: cmd, Cwd: tr.work}
		got := eng.Evaluate(ctx, req)
		if got.RuleID == "deny-unreadable" {
			t.Errorf("case %d (seed %d): sh reads %q but doit cannot: %s", i, seed, cmd, got.Reason)
		}
		traced += len(runs)
		permanent := ""
		for _, run := range runs {
			words := render(run.Argv)
			want := wordsVerdict(ctx, eng, Request{Command: words, Cwd: run.Cwd})
			if permissiveness(got.Decision) > permissiveness(want.Decision) {
				t.Errorf("case %d (seed %d): %q is %s (%s) but the shell runs %q in %s, which is %s (%s)",
					i, seed, cmd, got.Decision, got.RuleID, words, run.Cwd, want.Decision, want.RuleID)
			}
			if want.Decision == "deny" && !want.Bypassable && permanent == "" {
				permanent = words
			}
		}
		if permanent != "" {
			token, err := eng.IssueHumanApproval(req)
			if err != nil {
				t.Fatal(err)
			}
			approved := req
			approved.Approved = token
			if ev := eng.Evaluate(ctx, approved); ev.Decision != "deny" || ev.Bypassable {
				t.Errorf("case %d (seed %d): with an approval token %q is %s (%s), but the shell runs %q, which is permanently denied",
					i, seed, cmd, ev.Decision, ev.RuleID, permanent)
			}
		}
	}
	t.Logf("seed %d: %d commands checked, %d rejected by sh -n, %d executed commands traced", seed, checked, skipped, traced)
	if checked < n/2 {
		t.Fatalf("only %d of %d generated commands were valid sh", checked, n)
	}
	if traced == 0 {
		t.Fatal("the tracer recorded nothing")
	}
	words.finish(t)
}

// A job backgrounded inside a subshell is still running when sh exits.
// Its record belongs to the command that started it, never to the next.
func TestShellTracerKeepsALateBackgroundJobWithItsCommand(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	tr := newTracer(t)
	late := `( ( i=0; while [ $i -lt 30000 ]; do i=$((i+1)); done; rm -rf late ) & )`
	if got, want := fmt.Sprint(argvs(tr.trace(t, late))), fmt.Sprint([][]string{{"rm", "-rf", "late"}}); got != want {
		t.Errorf("traced %v for the command that starts the job, want %v", got, want)
	}
	if got := tr.trace(t, "true"); len(got) != 0 {
		t.Errorf("the next command's trace holds %v, which it never ran", got)
	}
}

// A job that outlives sh by more than the trace waits for is reported.
// Its record would otherwise be silently missing, and the property would
// pass on a command it never saw.
func TestShellTracerReportsAJobItStoppedWaitingFor(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	tr := newTracer(t)
	tr.waitDelay = time.Millisecond
	late := `( ( i=0; while [ $i -lt 30000 ]; do i=$((i+1)); done; rm -rf late ) & )`
	runs, err := tr.traceErr(t, late)
	if err == nil {
		t.Errorf("traced %v with no error, though the job was still running when the trace stopped waiting", argvs(runs))
	}
	// Let the job finish before the test's directory is removed: its
	// recorder writes the log this trace has already deleted.
	log := fmt.Sprintf("%s.%d", tr.log, tr.runs)
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		if data, err := os.ReadFile(log); err == nil && strings.HasSuffix(string(data), "\n") {
			return
		}
	}
	t.Fatal("the late job never ran")
}

// The harness itself: the recorder sees the words the shell passes,
// after quote removal and expansion, and nothing real runs.
func TestShellTracerRecordsExpandedWords(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	tr := newTracer(t)
	got := argvs(tr.trace(t, `rm -rf '/' /"usr" $S "$Q" && command git push $(printf -- --force)`))
	want := fmt.Sprint([][]string{{"rm", "-rf", "/", "/usr", "-rf", "/", "a b"}, {"git", "push", "--force"}})
	if fmt.Sprint(got) != want {
		t.Fatalf("traced %v, want %v", got, want)
	}
}

// The harness records the directory each command ran in, and the 🎯T68
// forms run the recorder, never the real program: a cd before rm, find
// and xargs behind sudo, a trap action and a command fed to sh.
func TestShellTracerFollowsTheT68Forms(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	tr := newTracer(t)
	got := tr.trace(t, `cd / && rm -rf usr; sudo find / -delete; echo / | sudo xargs rm -rf; trap 'rm -r x' EXIT; echo 'rm -f y' | sh`)
	want := []tracedRun{
		{Argv: []string{"rm", "-rf", "usr"}, Cwd: "/"},
		{Argv: []string{"find", "/", "-delete"}, Cwd: "/"},
		{Argv: []string{"xargs", "rm", "-rf"}, Cwd: "/"},
		{Argv: []string{"rm", "-f", "y"}, Cwd: "/"},
		{Argv: []string{"rm", "-r", "x"}, Cwd: "/"},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("traced %v, want %v", got, want)
	}
}

func argvs(runs []tracedRun) [][]string {
	out := make([][]string, len(runs))
	for i, r := range runs {
		out[i] = r.Argv
	}
	return out
}
