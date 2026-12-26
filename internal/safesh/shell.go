// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"
)

// RefusedStatus is the exit status of a command the policy refused.
const RefusedStatus = 126

// Options configures one run of the shell.
type Options struct {
	Policy *Policy
	Dir    string
	Env    []string
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
	// Name is $0 and Params are the positional parameters. A leading
	// "-e" style option in Params is a shell option, as for `set`.
	Name   string
	Params []string
	// Set holds shell options as for `set`, such as "-e".
	Set []string

	// Exec starts a program from its argument vector. Nil means really
	// start it. Tests pass a fake that records and starts nothing.
	Exec interp.ExecHandlerFunc
	Log  *Log
	// Self is this binary. `sh -c` and `bash script` started by the
	// command re-enter it, so the policy follows into nested shells.
	Self string
	// Inherited says the shell is already inside a kernel guard, which
	// its programs inherit; another cannot be applied. See InsideGuard.
	Inherited bool
	// DryRun sends writes nowhere and turns off builtins that act on
	// the machine. With a fake Exec it lets a command be interpreted
	// for measurement without doing anything.
	DryRun bool
	// SkipLookup starts a program by its bare name when it is not on
	// PATH, for a fake Exec that starts nothing.
	SkipLookup bool
	// Quiet drops the one-line reminder after a guarded program fails.
	Quiet bool
}

type shell struct {
	o        Options
	command  string
	started  atomic.Int64
	failed   atomic.Bool // a guarded program exited non-zero
	refusals atomic.Int64

	mu    sync.Mutex
	hints []string // paths a failed program named that its guard denies
}

// NestedFlag is the first argument safesh gives itself when a command
// starts a shell. A nested safesh never passes a command through: only
// the harness's own start, which no command line can produce, does.
const NestedFlag = "--nested"

var zshSplit = regexp.MustCompile(`\$\{=([A-Za-z_][A-Za-z0-9_]*)\}`)

// errRefused ends the run after a refusal; the message is already out.
var errRefused = errors.New("refused by safesh")

// Run interprets src and returns its exit status.
func Run(ctx context.Context, src string, o Options) int {
	if o.Exec == nil && testing.Testing() {
		panic("safesh: Run under go test without Options.Exec would start real programs; pass a fake")
	}
	if o.Name == "" {
		o.Name = "safesh"
	}
	start := time.Now()
	s := &shell{o: o, command: src}
	status := s.run(ctx, src)
	ms := time.Since(start).Milliseconds()
	var grants []string
	for _, g := range o.Policy.Grants {
		grants = append(grants, g.Path)
	}
	o.Log.Append(Event{Kind: "run", Dir: o.Dir, Command: src, Exit: &status, Millis: &ms,
		Started: int(s.started.Load()), Harness: harness(o.Env), Grants: grants})
	if status != 0 && s.failed.Load() && s.refusals.Load() == 0 && !o.Quiet && !o.Inherited {
		fmt.Fprint(o.Stderr, s.failureNote())
	}
	return status
}

// failureNote is the line added after a guarded program fails. The
// kernel does not say which call it denied, and on this macOS a profile
// applied by sandbox-exec leaves nothing in the system log either, so
// the note names the paths the command itself gave that its guard
// denies. It is a likely cause, said as one, not a finding.
func (s *shell) failureNote() string {
	explain := "safesh --explain"
	if s.o.Self != "" {
		explain = s.o.Self + " --explain"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.hints) == 0 {
		return "safesh: note: if that failure is \"Operation not permitted\", it is the write guard, which sudo, chmod and retries cannot change. `" + explain + "` lists what this folder may write and remove. (If it is \"sandbox_apply: Operation not permitted\", the program starts a sandbox of its own, which cannot nest: give the owner the exact command and folder to list.)\n"
	}
	var b strings.Builder
	b.WriteString("safesh: note: if that failure is \"Operation not permitted\", the likely cause is a path this command named:\n")
	for _, h := range s.hints {
		b.WriteString("  " + h + "\n")
	}
	b.WriteString("  This is the write guard; sudo, chmod and retries cannot change it. See `" + explain + "`.\n")
	return b.String()
}

// hint records, for a guarded program that failed, each path it was
// given that its guard denies writing or removing. It costs a few
// string comparisons and nothing unless a program fails.
func (s *shell) hint(dir string, args, scope []string) {
	pol := s.o.Policy
	for _, a := range args[min(1, len(args)):] {
		if _, v, ok := strings.Cut(a, "="); ok && strings.HasPrefix(a, "-") {
			a = v
		}
		if a == "" || strings.HasPrefix(a, "-") || len(a) > 1024 || !strings.Contains(a, "/") && !present(filepath.Join(dir, a)) {
			continue
		}
		path := absPath(dir, a)
		if !present(filepath.Dir(path)) {
			continue // a word with a slash in it, not a path
		}
		var h string
		_, kept := anyWithin(pol.kept(), path)
		_, project := anyWithin(pol.Projects, path)
		_, inScope := anyWithin(scope, path)
		switch {
		case !pol.writable(path):
			h = path + ": read-only here (outside the folders commands may write)"
		case kept:
			h = path + ": may be written, but nothing there may be removed, renamed or replaced"
		case project && !inScope:
			h = path + ": in a project this command neither runs in nor names, so nothing there may be removed or renamed (a save that renames a temporary file into place counts)"
		default:
			continue
		}
		s.mu.Lock()
		if len(s.hints) < 4 && !slices.Contains(s.hints, h) {
			s.hints = append(s.hints, h)
		}
		s.mu.Unlock()
	}
}

func present(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func (s *shell) run(ctx context.Context, src string) int {
	o := s.o
	parse := func(src string) (*syntax.File, error) {
		return syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(src), o.Name)
	}
	file, err := parse(src)
	if err != nil && zshSplit.MatchString(src) {
		// ${=name} is zsh for "split this variable into words", which is
		// what bash does with a plain unquoted $name. Agents running
		// under zsh write it; it is the one zsh form common enough to
		// translate.
		file, err = parse(zshSplit.ReplaceAllString(src, "${$1}"))
	}
	if err != nil {
		fmt.Fprintf(o.Stderr, "safesh: syntax error: %v\n"+
			"  safesh reads bash syntax. Rewrite the command in plain bash; zsh-only forms are not accepted.\n", err)
		return 2
	}
	// The interpreter has no noclobber, so ">|" (which Claude Code's
	// wrapper uses) is plain ">".
	syntax.Walk(file, func(n syntax.Node) bool {
		if rd, ok := n.(*syntax.Redirect); ok && rd.Op == syntax.RdrClob {
			rd.Op = syntax.RdrOut
		}
		return true
	})
	opts := []interp.RunnerOption{
		interp.Dir(o.Dir),
		interp.Env(expand.ListEnviron(o.Env...)),
		interp.StdIO(o.Stdin, o.Stdout, o.Stderr),
		interp.Params(append(append(append([]string{}, o.Set...), "--"), o.Params...)...),
		interp.OpenHandler(s.open),
		interp.ExecHandlers(s.exec),
	}
	opts = append(opts, interp.CallHandler(s.call))
	r, err := interp.New(opts...)
	if err != nil {
		fmt.Fprintf(o.Stderr, "safesh: %v\n", err)
		return 2
	}
	err = r.Run(ctx, file)
	var exit interp.ExitStatus
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errRefused) || s.refusals.Load() > 0 && !errors.As(err, &exit):
		return RefusedStatus
	case errors.As(err, &exit):
		return int(exit)
	default:
		fmt.Fprintf(o.Stderr, "safesh: %v\n", err)
		return 1
	}
}

// printfPrecision matches a printf format the interpreter's builtin
// rejects: a precision, as in %.2f.
var printfPrecision = regexp.MustCompile(`%[-+ 0#]*[0-9*]*\.[0-9*]*[a-zA-Z]`)

// call sees every simple command, builtins included, after expansion.
func (s *shell) call(_ context.Context, args []string) ([]string, error) {
	switch args[0] {
	case "printf":
		// Hand a format the builtin cannot do to the system's printf.
		if len(args) > 1 && args[1] != "-v" && printfPrecision.MatchString(args[1]) {
			return append([]string{"/usr/bin/printf"}, args[1:]...), nil
		}
	case "kill", "umask", "ulimit", "disown":
		if s.o.DryRun {
			return []string{":"}, nil
		}
	}
	return args, nil
}

// refuse reports a refusal to the agent and the log. The run ends: a
// command after a refused one was written expecting it to have happened.
func (s *shell) refuse(hc interp.HandlerContext, r *Refusal, what string, argv []string) {
	s.refusals.Add(1)
	fmt.Fprint(hc.Stderr, r.Message(what))
	fmt.Fprint(hc.Stderr, "  The rest of this command line did not run.\n")
	s.o.Log.Append(Event{Kind: "refused", Dir: hc.Dir, Command: s.command, Argv: argv,
		Op: r.Op, Path: r.Path, Why: r.Why, Harness: harness(s.o.Env)})
}

const writeFlags = os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREATE | os.O_TRUNC

// open is the redirection handler: every file the interpreter itself
// opens comes through here with its expanded path.
func (s *shell) open(ctx context.Context, path string, flag int, perm os.FileMode) (io.ReadWriteCloser, error) {
	hc := interp.HandlerCtx(ctx)
	if path != "" && !filepath.IsAbs(path) {
		path = filepath.Join(hc.Dir, path)
	}
	if flag&writeFlags != 0 {
		if r := s.o.Policy.CheckWrite(absPath(hc.Dir, path)); r != nil {
			s.refuse(hc, r, "> "+path, nil)
			return nil, errRefused
		}
		if s.o.DryRun {
			return discard{}, nil
		}
	}
	return os.OpenFile(path, flag, perm)
}

type discard struct{}

func (discard) Read([]byte) (int, error)    { return 0, io.EOF }
func (discard) Write(p []byte) (int, error) { return len(p), nil }
func (discard) Close() error                { return nil }

// shells are the programs whose command the interpreter takes over.
var shells = map[string]bool{"sh": true, "bash": true}

// exec is the program handler: every external command comes through
// here as its expanded argument vector.
func (s *shell) exec(next interp.ExecHandlerFunc) interp.ExecHandlerFunc {
	if s.o.Exec != nil {
		next = s.o.Exec
	}
	return func(ctx context.Context, args []string) error {
		hc := interp.HandlerCtx(ctx)
		pol := s.o.Policy
		if r := pol.CheckArgv(hc.Dir, args); r != nil {
			s.refuse(hc, r, strings.Join(args, " "), args)
			return errRefused
		}
		path, err := interp.LookPathDir(hc.Dir, hc.Env, args[0])
		if err != nil {
			if !s.o.SkipLookup {
				fmt.Fprintf(hc.Stderr, "safesh: %s: command not found\n", args[0])
				return interp.ExitStatus(127)
			}
			path = args[0]
		}
		s.started.Add(1)
		switch {
		case s.o.Self != "" && (shells[filepath.Base(path)] || realPath(path) == realPath(s.o.Self)):
			// The nested shell is this interpreter again. It is not put
			// in the guard itself; it guards what it starts. That holds
			// for safesh called by its own name too.
			return next(ctx, append([]string{s.o.Self, NestedFlag}, args[1:]...))
		case s.o.Inherited:
			return next(ctx, append([]string{path}, args[1:]...))
		}
		unguarded := func(why string) error {
			s.o.Log.Append(Event{Kind: "unguarded", Dir: hc.Dir, Command: s.command, Argv: args,
				Why: why, Harness: harness(s.o.Env)})
			return next(ctx, append([]string{path}, args[1:]...))
		}
		// A self-sandboxing program is known by its file. Behind a
		// wrapper (env, nice) the program is looked up the way the
		// wrapper will, and started by the path that was judged.
		if real := unwrap(args); len(real) > 0 {
			program := path
			if at := len(args) - len(real); at > 0 {
				if program, err = interp.LookPathDir(hc.Dir, hc.Env, real[0]); err == nil {
					args = slices.Concat(args[:at], []string{program}, real[1:])
				}
			}
			if err == nil {
				if u := pol.unguarded(realPath(program), real[1:]); u != nil {
					return unguarded(u.Reason)
				}
			}
		}
		if c := pol.unguardedCommand(hc.Dir, args); c != nil {
			return unguarded(c.Reason)
		}
		scope := pol.RemoveScope(hc.Dir, args)
		guarded := append([]string{SandboxExec, "-p", pol.Profile(scope), path}, args[1:]...)
		err = next(ctx, guarded)
		if err != nil {
			s.failed.Store(true)
			s.hint(hc.Dir, args, scope)
		}
		return err
	}
}

// InsideGuard reports whether this process is already inside a sandbox
// that denies writes, by trying to create a file where no user can: the
// kernel answers EPERM for a sandbox and EACCES otherwise. Nothing is
// created either way.
func InsideGuard() bool {
	fd, err := syscall.Open("/var/db/.safesh-probe", syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0o600)
	if err == nil {
		// Only root gets here.
		syscall.Close(fd)
		syscall.Unlink("/var/db/.safesh-probe")
		return false
	}
	return errors.Is(err, syscall.EPERM)
}

// harness names the agent harness from its environment, for the log.
func harness(env []string) string {
	for _, kv := range env {
		switch k, _, _ := strings.Cut(kv, "="); k {
		case "CLAUDECODE":
			return "claude-code"
		case "CODEX_SANDBOX", "CODEX_HOME", "CODEX_THREAD_ID":
			return "codex"
		case "CURSOR_AGENT", "CURSOR_TRACE_ID":
			return "cursor"
		}
	}
	return ""
}

// Explain describes the policy in words, for `safesh --explain`.
func (p *Policy) Explain(dir string) string {
	var b strings.Builder
	list := func(title string, paths []string) {
		fmt.Fprintf(&b, "%s\n", title)
		for _, path := range paths {
			fmt.Fprintf(&b, "  %s\n", path)
		}
	}
	b.WriteString("safesh runs this command line itself and starts each program inside a kernel write guard.\n")
	b.WriteString("Reading, the network and running programs are not restricted. Writing is:\n\n")
	list("Write, remove and rename freely (temporary folders, tool state, caches):", append(append([]string{}, p.Temp...), p.State...))
	list("\nWrite anywhere inside; remove and rename only inside the project the command runs in or names\n(this rule wins where one of these lies inside a folder above):", p.Projects)
	if scope := p.RemoveScope(dir, nil); len(scope) > 0 {
		list("\nFrom this folder, that project is:", scope)
	} else {
		b.WriteString("\nThis folder is in no project, so a program started here can remove nothing in the project folders\nunless the command names the project.\n")
	}
	if len(p.Keep) > 0 {
		list("\nWrite, but never remove, rename or replace anything inside:", p.Keep)
	}
	if len(p.NeverRemove) > 0 {
		list("\nNever removed or renamed, with everything inside:", p.NeverRemove)
	}
	b.WriteString("\nEverything else, including the rest of the home folder, is read-only.\n")
	b.WriteString("Never removable: the disk root, the home folder, the folders above, each folder listed here, a\nfolder holding several repositories, a repository's main checkout.\n")
	b.WriteString("\nPrograms that start their own sandbox run outside the kernel guard, logged:\n")
	for _, u := range p.Unguarded {
		fmt.Fprintf(&b, "  %s %s (%s)\n", u.Program, strings.Join(u.Args, " "), u.Reason)
	}
	for _, c := range p.Commands {
		more := ""
		if c.MoreArgs {
			more = " …"
		}
		fmt.Fprintf(&b, "  in %s and its worktrees: %s%s (%s)\n", c.Project, strings.Join(c.Argv, " "), more, c.Reason)
	}
	for _, g := range p.Grants {
		what := "write"
		if g.Remove {
			what = "write and remove"
		}
		fmt.Fprintf(&b, "\nGranted until %s by %s: %s in %s (%s)\n", g.Until.Local().Format("15:04 on 2 Jan"), g.GrantedBy, what, g.Path, g.Reason)
	}
	b.WriteString("\nA path outside these needs a grant from the owner or the Overseer. No command can give itself one:\nsay which path, for how long and why.\n")
	fmt.Fprintf(&b, "\nIn force: %s. Only the owner changes them.\n", p.Source)
	b.WriteString("\nA refusal is a fixed rule. Do not retry, respell or reach for sudo: tell the owner what you need.\n")
	return b.String()
}
