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
	"strings"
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
}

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
	o.Log.Append(Event{Kind: "run", Dir: o.Dir, Command: src, Exit: &status, Millis: &ms,
		Started: int(s.started.Load()), Harness: harness(o.Env)})
	if status != 0 && s.failed.Load() && s.refusals.Load() == 0 && !o.Quiet && !o.Inherited {
		fmt.Fprint(o.Stderr, "safesh: note: programs here run under a write guard. If the failure above is "+
			"\"Operation not permitted\" on a write, removal or rename, the path is outside this command's reach "+
			"(see `safesh --explain`); sudo, chmod and retries cannot change that.\n")
	}
	return status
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
		real := unwrap(args)
		switch {
		case shells[filepath.Base(path)] && s.o.Self != "":
			// The nested shell is this interpreter again. It is not put
			// in the guard itself; it guards what it starts.
			return next(ctx, append([]string{s.o.Self}, args[1:]...))
		case s.o.Inherited:
			return next(ctx, append([]string{path}, args[1:]...))
		}
		if len(real) > 0 {
			if u := pol.unguarded(real[0], real[1:]); u != nil {
				s.o.Log.Append(Event{Kind: "unguarded", Dir: hc.Dir, Command: s.command, Argv: args,
					Why: u.Reason, Harness: harness(s.o.Env)})
				return next(ctx, append([]string{path}, args[1:]...))
			}
		}
		profile := pol.Profile(pol.RemoveScope(hc.Dir, args))
		guarded := append([]string{SandboxExec, "-p", profile, path}, args[1:]...)
		err = next(ctx, guarded)
		if err != nil {
			s.failed.Store(true)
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
	list("\nWrite anywhere inside; remove and rename only inside the project the command runs in or names:", p.Projects)
	if scope := p.RemoveScope(dir, nil); len(scope) > 0 {
		list("\nFrom this folder, that project is:", scope)
	} else {
		b.WriteString("\nThis folder is in no project, so a program started here can remove nothing in the project folders\nunless the command names the project.\n")
	}
	b.WriteString("\nEverything else, including the rest of the home folder, is read-only.\n")
	b.WriteString("Never removable: the disk root, the home folder, the folders above, a folder holding several\nrepositories, a repository's main checkout.\n")
	b.WriteString("\nPrograms that start their own sandbox run outside the kernel guard, logged:\n")
	for _, u := range p.Unguarded {
		fmt.Fprintf(&b, "  %s %s (%s)\n", u.Program, strings.Join(u.Args, " "), u.Reason)
	}
	b.WriteString("\nA refusal is a fixed rule. Do not retry, respell or reach for sudo: tell the owner what you need.\n")
	return b.String()
}
