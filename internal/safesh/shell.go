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
	// Report is set in a shell a command started: its refusals go to
	// the shell that started it, which says them. See nested.go.
	Report io.Writer
	// LineDone, when set, is told the status as soon as the line has
	// ended; Run then finishes what the line left running before it
	// returns. quiet says none of that will write to the standard
	// streams of this process. See async.go.
	LineDone func(status int, quiet bool)
}

type shell struct {
	o        Options
	command  string
	started  atomic.Int64
	denied   atomic.Bool // a guarded program failed saying the kernel refused it
	refusals atomic.Int64
	// ended is set once the line's status is given. writers counts the
	// >(…) substitutions that status waits for; detachedSubst and quiet
	// are read from the text before it runs. See async.go.
	ended         atomic.Bool
	writers       atomic.Int64
	detachedSubst map[syntax.Pos]bool
	quiet         bool
	// stranded closes when a substitution can never finish; see strand.
	stranded   chan struct{}
	strandOnce sync.Once
	// broken says safesh itself could not do what the command line
	// needs (a pipe for a process substitution), and stopped it.
	broken atomic.Bool
	// stop ends the run at the first refusal: nothing more is started
	// or opened, wherever in the command line the refusal happened.
	stop      context.CancelFunc
	inherited sync.Once
	// scratch holds the named pipes of process substitutions.
	scratch scratch

	mu    sync.Mutex
	hints []string // paths a failed program named that its guard denies
}

// PrefixName is the name safesh takes the form of
// CLAUDE_CODE_SHELL_PREFIX under: its one argument is the command.
const PrefixName = "safesh-prefix"

// mustFake is set by this package's tests: Run then insists on a fake
// program starter. The shipped binary carries no test code.
var mustFake bool

// GuardedEnv, set to 1, asks cv for a guarded job. safesh sets it for
// the programs it guards. cv also asks the kernel (GuardMark); the
// variable can only add the mark, never remove it.
const GuardedEnv = "CV_GUARDED"

// NestedFlag is the first argument safesh gives itself when a command
// starts a shell, alone or as --nested=FD (see nested.go). A nested
// safesh never passes a command through: only the harness's own start,
// which no command line can produce, does.
const NestedFlag = "--nested"

var zshSplit = regexp.MustCompile(`\$\{=([A-Za-z_][A-Za-z0-9_]*)\}`)

// errRefused ends the run after a refusal; the message is already out.
var errRefused = errors.New("refused by safesh")

// Run interprets src and returns its exit status.
func Run(ctx context.Context, src string, o Options) int {
	if o.Exec == nil && mustFake {
		panic("safesh: Run under go test without Options.Exec would start real programs; pass a fake")
	}
	if o.Name == "" {
		o.Name = "safesh"
	}
	start := time.Now()
	s := &shell{o: o, command: src, stranded: make(chan struct{})}
	status, rest := s.run(ctx, src)
	ms := time.Since(start).Milliseconds()
	var grants []string
	for _, g := range o.Policy.Grants {
		grants = append(grants, g.Path)
	}
	o.Log.Append(Event{Kind: "run", Dir: o.Dir, Command: src, Exit: &status, Millis: &ms,
		Started: int(s.started.Load()), Harness: harness(o.Env), Grants: grants})
	if status != 0 && s.denied.Load() && s.refusals.Load() == 0 && !o.Quiet && !o.Inherited {
		fmt.Fprint(o.Stderr, s.failureNote())
	}
	s.ended.Store(true)
	if o.LineDone != nil {
		o.LineDone(status, s.quiet && s.writers.Load() == 0)
	}
	rest()
	return status
}

// failureNote is the line added after a guarded program fails saying the
// kernel refused it (see note.go). The kernel does not say which call it
// denied, and on this macOS a profile applied by sandbox-exec leaves
// nothing in the system log either, so the note names the paths the
// command itself gave that its guard denies. It is a likely cause, said
// as one, not a finding.
func (s *shell) failureNote() string {
	explain := "safesh --explain"
	if s.o.Self != "" {
		explain = s.o.Self + " --explain"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.hints) == 0 {
		return "safesh: note: a program reported \"Operation not permitted\". If it was writing or removing, it is the write guard, which sudo, chmod and retries cannot change. `" + explain + "` lists what this folder may write and remove. (If it is \"sandbox_apply: Operation not permitted\", the program starts a sandbox of its own, which cannot nest. For swift build, test, run or package add --disable-sandbox: this guard already fences it. For anything else give the owner the exact command and folder.)\n"
	}
	var b strings.Builder
	b.WriteString("safesh: note: a program reported \"Operation not permitted\"; the likely cause is a path this command named:\n")
	for _, h := range s.hints {
		b.WriteString("  " + h + "\n")
	}
	b.WriteString("  This is the write guard; sudo, chmod and retries cannot change it. See `" + explain + "`.\n")
	return b.String()
}

// hint records, for a guarded program the kernel refused, each path it
// was given that its guard denies writing or removing.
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

func (s *shell) run(ctx context.Context, src string) (status int, rest func()) {
	o := s.o
	rest = func() {}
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
		return 2, rest
	}
	// The interpreter has no coprocesses, and would run the line without
	// the one it was written around.
	if coproc := s.scan(file); coproc != nil {
		fmt.Fprintf(o.Stderr, "safesh: line %d: coproc is not supported, so nothing was run.\n"+
			"  Use a pipeline, or a background job that reads and writes files.\n", coproc.Pos().Line())
		return 2, rest
	}
	// The interpreter has no noclobber, so ">|" (which Claude Code's
	// wrapper uses) is plain ">".
	syntax.Walk(file, func(n syntax.Node) bool {
		if rd, ok := n.(*syntax.Redirect); ok && rd.Op == syntax.RdrClob {
			rd.Op = syntax.RdrOut
		}
		return true
	})
	// Not inside an inherited sandbox: safesh guards nothing there, and
	// only its own guard marks a job.
	env := o.Env
	if !o.Inherited {
		env = append(slices.Clip(env), GuardedEnv+"=1")
	}
	opts := []interp.RunnerOption{
		interp.Dir(o.Dir),
		interp.Env(expand.ListEnviron(env...)),
		interp.StdIO(o.Stdin, o.Stdout, o.Stderr),
		interp.Params(append(append(append([]string{}, o.Set...), "--"), o.Params...)...),
		interp.OpenHandler(s.open),
		interp.ProcSubstHandler(s.procSubst),
		interp.ExecHandlers(s.exec),
	}
	opts = append(opts, interp.CallHandler(s.call))
	r, err := interp.New(opts...)
	if err != nil {
		fmt.Fprintf(o.Stderr, "safesh: %v\n", err)
		return 2, rest
	}
	// Cancelled by a refusal or by the caller's ctx. Both stop what the
	// line left running; the end of the line does not.
	ctx, s.stop = context.WithCancel(ctx)
	err = r.Run(ctx, file)
	background := make(chan struct{})
	go func() {
		r.WaitBackground()
		close(background)
	}()
	wait := func() {
		select {
		case <-background:
		case <-s.stranded:
		}
	}
	rest = func() {
		wait()
		s.scratch.finish()
		s.stop()
	}
	if o.LineDone == nil {
		wait()
	} else {
		s.settle(background)
	}
	var exit interp.ExitStatus
	switch {
	// A refusal anywhere is the status of the whole command line: in a
	// subshell, a substitution or a background job the interpreter would
	// otherwise carry on, or report the status of something else.
	case s.refusals.Load() > 0 || errors.Is(err, errRefused):
		return RefusedStatus, rest
	case s.broken.Load():
		return 1, rest
	case err == nil:
		return 0, rest
	case errors.As(err, &exit):
		return int(exit), rest
	default:
		fmt.Fprintf(o.Stderr, "safesh: %v\n", err)
		return 1, rest
	}
}

// printfPrecision matches a printf format the interpreter's builtin
// rejects: a precision, as in %.2f.
var printfPrecision = regexp.MustCompile(`%[-+ 0#]*[0-9*]*\.[0-9*]*[a-zA-Z]`)

// call sees every simple command, builtins included, after expansion.
func (s *shell) call(ctx context.Context, args []string) ([]string, error) {
	switch args[0] {
	case "echo", "printf":
		// As SIGPIPE would end the subshell; see readerGone.
		if !(len(args) > 1 && args[0] == "printf" && args[1] == "-v") && readerGone(interp.HandlerCtx(ctx).Stdout) {
			return []string{"exit", "141"}, nil
		}
		if args[0] == "echo" {
			break
		}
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

// refuse reports a refusal to the agent and the log, and ends the run:
// a command after a refused one was written expecting it to have
// happened. The message goes to safesh's own standard error, not the
// command's, which the command line may have sent to /dev/null.
func (s *shell) refuse(dir string, r *Refusal, what string, argv []string) {
	s.o.Log.Append(Event{Kind: "refused", Dir: dir, Command: s.command, Argv: argv,
		Op: r.Op, Path: r.Path, Why: r.Why, Harness: harness(s.o.Env)})
	s.deliver(r.Message(what))
}

const writeFlags = os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREATE | os.O_TRUNC

// open is the redirection handler: every file the interpreter itself
// opens comes through here with its expanded path.
//
// A write is judged twice, and neither time on the text. First the path
// the kernel would reach (realPath) is judged. Then that path, not the
// one typed, is opened so that no symbolic link is followed and nothing
// is truncated, the kernel is asked what file the descriptor holds, and
// that is judged again before a byte changes. A path swapped between
// the two moments fails to open; it is never followed.
func (s *shell) open(ctx context.Context, path string, flag int, perm os.FileMode) (io.ReadWriteCloser, error) {
	hc := interp.HandlerCtx(ctx)
	if s.refusals.Load() > 0 {
		return nil, errRefused
	}
	if flag&writeFlags == 0 {
		if path != "" && !filepath.IsAbs(path) {
			path = hc.Dir + "/" + path
		}
		return os.OpenFile(path, flag, perm)
	}
	real := absPath(hc.Dir, path)
	if r := s.o.Policy.CheckWrite(real); r != nil {
		s.refuse(hc.Dir, r, "> "+path, nil)
		return nil, errRefused
	}
	if s.o.DryRun {
		return discard{}, nil
	}
	f, err := openJudged(real, flag, perm)
	if err != nil {
		return nil, err
	}
	if got, ok := openedPath(f, real); !ok {
		f.Close()
		return nil, &os.PathError{Op: "open", Path: path, Err: errors.New("safesh cannot tell which file this opened, so it was not written")}
	} else if r := s.o.Policy.CheckWrite(got); r != nil {
		f.Close()
		s.refuse(hc.Dir, r, "> "+path, nil)
		return nil, errRefused
	}
	if flag&os.O_TRUNC != 0 {
		if info, err := f.Stat(); err == nil && info.Mode().IsRegular() {
			if err := f.Truncate(0); err != nil {
				f.Close()
				return nil, err
			}
		}
	}
	return f, nil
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
		if s.refusals.Load() > 0 {
			return errRefused
		}
		pol := s.o.Policy
		if r := pol.CheckArgv(hc.Dir, args); r != nil {
			s.refuse(hc.Dir, r, strings.Join(args, " "), args)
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
		// The file that will run, whatever name led to it.
		program := absPath(hc.Dir, path)
		switch {
		case s.o.Self != "" && (shells[filepath.Base(path)] || program == realPath(s.o.Self)):
			// The nested shell is this interpreter again. It is not put
			// in the guard itself; it guards what it starts. That holds
			// for safesh called by its own name too, and by the name it
			// takes a prefix command under.
			var nested []string
			if !shells[filepath.Base(path)] && filepath.Base(path) == PrefixName {
				nested = append(nested, "--prefix")
			}
			nested = append(nested, args[1:]...)
			if s.o.Exec != nil {
				// A stand-in starts nothing, so there is nothing to hear.
				return next(ctx, append([]string{s.o.Self, NestedFlag}, nested...))
			}
			return s.startNested(ctx, next, s.o.Self, nested)
		case s.o.Inherited:
			// No guard of safesh's own can be applied inside another
			// sandbox. Say so in the log, once a run.
			s.inherited.Do(func() {
				s.o.Log.Append(Event{Kind: "inherited", Dir: hc.Dir, Command: s.command, Harness: harness(s.o.Env),
					Why: "safesh is itself inside a sandbox, so programs start with that one and no guard of safesh's own"})
			})
			return next(ctx, append([]string{path}, args[1:]...))
		}
		if why := pol.exempt(hc.Dir, program, args); why != "" {
			s.o.Log.Append(Event{Kind: "unguarded", Dir: hc.Dir, Command: s.command, Argv: args,
				Path: program, Why: why, Harness: harness(s.o.Env)})
			return next(ctx, unguardedStart(hc.Env, program, args[1:]))
		}
		scope := pol.RemoveScope(hc.Dir, args)
		guarded := append([]string{SandboxExec, "-p", pol.Profile(scope), path}, args[1:]...)
		output := markOutput(hc.Stdout, hc.Stderr)
		err = next(ctx, guarded)
		if err != nil && output.sayRefused() {
			s.denied.Store(true)
			s.hint(hc.Dir, args, scope)
		}
		return err
	}
}

// unguardedStart is the argument vector that starts program outside the
// guard: by the path that was judged, and without the variables in env
// that would make it load code or pick a toolchain of the command
// line's choosing (see Scrubbed). GuardedEnv goes too: safesh sets it
// for what it guards, and this program is not guarded.
func unguardedStart(env expand.Environ, program string, args []string) []string {
	var names, drop []string
	env.Each(func(name string, vr expand.Variable) bool {
		if vr.Exported && (Scrubbed(name) || name == GuardedEnv) {
			names = append(names, name)
		}
		return true
	})
	slices.Sort(names)
	for _, name := range names {
		drop = append(drop, "-u", name)
	}
	if len(drop) == 0 {
		return append([]string{program}, args...)
	}
	return slices.Concat([]string{"/usr/bin/env"}, drop, []string{program}, args)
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

// GuardAnswers puts the two questions of GuardMark to the kernel, as cv
// does, and returns what it said to each: "EPERM" when the sandbox
// refused, "EACCES" when the folder's owner did, "created" when the file
// was made (root only; it is removed again), or the error's own text.
// Inside safesh's guard the answers are EPERM for GuardProbe and EACCES
// for GuardMark.
func GuardAnswers() (probe, mark string) {
	answer := func(path string) string {
		fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL, 0o600)
		switch {
		case err == nil:
			syscall.Close(fd)
			syscall.Unlink(path)
			return "created"
		case errors.Is(err, syscall.EPERM):
			return "EPERM"
		case errors.Is(err, syscall.EACCES):
			return "EACCES"
		}
		return err.Error()
	}
	return answer(GuardProbe), answer(GuardMark)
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
