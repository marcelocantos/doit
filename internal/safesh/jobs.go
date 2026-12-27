// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"
)

// The library's background job is a goroutine, and its $! a name of its
// own (g1). It reports a process ID only when safesh's handlers are not
// in use, and never for a job with a redirection, which is the form an
// agent uses: `server >log 2>&1 &`. So safesh does it. Where a job is one
// program, or a pipeline ending in one, safesh starts that program itself
// and $! is its process ID, which kill, wait and ps take as in bash. A
// job of shell code (a loop, a group, `a && b &`, a function) has no
// process, and its $! is still g1, which kill and wait take.

const (
	// bangVar stands for $! in a command line with a background job.
	bangVar = "__safesh_bang"
	// jobCommand is the command safesh writes after a job that is one
	// program, to learn that program's process ID. No program is run.
	jobCommand = "__safesh_job"
	// pidWait bounds the wait for a job to start its program. It takes
	// longer only when the job never gets that far.
	pidWait = 2 * time.Second
	// markedFrom is the offset given to the first job's program, and the
	// ones after it follow. No text is this long, so code parsed while
	// the line runs (eval, source, a trap), whose offsets start at 0
	// again, is never taken for a job's program.
	markedFrom = 1 << 30
)

// jobSlot takes the reports of the jobs whose program is one place in
// the text: a process ID, or 0 when no program was started.
type jobSlot struct {
	started chan int
	// lost is set when a report did not come in time. A later one could
	// be taken for another job's, so no more are read.
	lost bool
}

// jobs rewrites a command line that has background jobs: $! becomes
// bangVar, and each job is followed by the statement that sets it.
func (s *shell) rewriteJobs(file *syntax.File) {
	background := false
	s.funcs = map[string]bool{}
	syntax.Walk(file, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.Stmt:
			background = background || n.Background
		case *syntax.FuncDecl:
			if n.Name != nil {
				s.funcs[n.Name.Value] = true
			}
		}
		return true
	})
	if !background {
		return
	}
	syntax.Walk(file, func(n syntax.Node) bool {
		if p, ok := n.(*syntax.ParamExp); ok && p.Param != nil && p.Param.Value == "!" {
			name := *p.Param
			name.Value = bangVar
			p.Param = &name
		}
		return true
	})
	s.slots = map[uint]*jobSlot{}
	s.jobOfPID = map[string]string{}
	var lists []*[]*syntax.Stmt
	syntax.Walk(file, func(n syntax.Node) bool {
		switch n := n.(type) {
		case *syntax.File:
			lists = append(lists, &n.Stmts)
		case *syntax.Block:
			lists = append(lists, &n.Stmts)
		case *syntax.Subshell:
			lists = append(lists, &n.Stmts)
		case *syntax.CmdSubst:
			lists = append(lists, &n.Stmts)
		case *syntax.ProcSubst:
			lists = append(lists, &n.Stmts)
		case *syntax.IfClause:
			lists = append(lists, &n.Cond, &n.Then)
		case *syntax.WhileClause:
			lists = append(lists, &n.Cond, &n.Do)
		case *syntax.ForClause:
			lists = append(lists, &n.Do)
		case *syntax.CaseItem:
			lists = append(lists, &n.Stmts)
		}
		return true
	})
	for _, list := range lists {
		var out []*syntax.Stmt
		for _, st := range *list {
			out = append(out, st)
			if !st.Background {
				continue
			}
			text := bangVar + "=$!"
			if call := programCall(st.Cmd); call != nil {
				offset := markedFrom + uint(len(s.slots))
				if mark(call.Args[0], offset) {
					s.slots[offset] = &jobSlot{started: make(chan int, 64)}
					text += fmt.Sprintf("\n%s=$(%s $%s %d)", bangVar, jobCommand, bangVar, offset)
				}
			}
			after, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(text), "")
			if err != nil {
				panic("safesh: its own statement does not parse: " + err.Error())
			}
			out = append(out, after.Stmts...)
		}
		*list = out
	}
}

// mark gives word the offset, keeping its line and column, so that the
// handlers know the program it starts. It reports false for a word that
// opens with something whose position cannot be set.
func mark(word *syntax.Word, offset uint) bool {
	first := word.Parts[0]
	at := syntax.NewPos(offset, first.Pos().Line(), first.Pos().Col())
	switch part := first.(type) {
	case *syntax.Lit:
		part.ValuePos = at
	case *syntax.SglQuoted:
		part.Left = at
	case *syntax.DblQuoted:
		part.Left = at
	case *syntax.ParamExp:
		part.Dollar = at
	case *syntax.CmdSubst:
		part.Left = at
	default:
		return false
	}
	return true
}

// programCall is the simple command whose process is the job's: the
// command itself, or the last of a pipeline.
func programCall(cmd syntax.Command) *syntax.CallExpr {
	switch cmd := cmd.(type) {
	case *syntax.CallExpr:
		if len(cmd.Args) > 0 {
			return cmd
		}
	case *syntax.BinaryCmd:
		if (cmd.Op == syntax.Pipe || cmd.Op == syntax.PipeAll) && !cmd.Y.Background {
			return programCall(cmd.Y.Cmd)
		}
	}
	return nil
}

// reporter returns what tells a job's process ID, when the command at
// this place in the text is a job's program. Only its first call counts.
func (s *shell) reporter(pos syntax.Pos) func(int) {
	slot := s.slots[pos.Offset()]
	if slot == nil || !pos.IsValid() {
		return nil
	}
	done := false
	return func(pid int) {
		if done {
			return
		}
		done = true
		select {
		case slot.started <- pid:
		default:
		}
	}
}

// jobPID answers jobCommand: the process ID of the job just started, or
// the library's name for it when it started no program.
func (s *shell) jobPID(ctx context.Context, name, offset string) string {
	at, err := strconv.ParseUint(offset, 10, 32)
	slot := s.slots[uint(at)]
	if err != nil || slot == nil {
		return name
	}
	s.mu.Lock()
	lost := slot.lost
	s.mu.Unlock()
	if lost {
		return name
	}
	select {
	case pid := <-slot.started:
		if pid == 0 {
			return name
		}
		number := strconv.Itoa(pid)
		s.mu.Lock()
		s.jobOfPID[number] = name
		s.mu.Unlock()
		return number
	case <-ctx.Done():
	case <-time.After(pidWait):
		s.mu.Lock()
		slot.lost = true
		s.mu.Unlock()
	}
	return name
}

// jobArgs gives wait and disown the library's name for each process ID
// that is one of this shell's jobs.
func (s *shell) jobArgs(args []string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := slices.Clone(args)
	for i := 1; i < len(out); i++ {
		if name, ok := s.jobOfPID[out[i]]; ok {
			out[i] = name
		}
	}
	return out
}

var (
	processID = regexp.MustCompile(`^-?[0-9]+$`)
	jobName   = regexp.MustCompile(`^g[0-9]+$`)
	// killNumber is what /bin/kill reads as a number, spaces before it
	// taken off.
	killNumber = regexp.MustCompile(`^[+-]?[0-9]+$`)
)

// signalRefusal judges a kill, the builtin or the program, by its words.
// A process may be named by its ID. A process group may be signalled
// only where this command line started it, and every process never.
func (s *shell) signalRefusal(args []string) *Refusal {
	rest, signal := args[1:], ""
	if len(rest) > 0 && len(rest[0]) > 1 && rest[0][0] == '-' && rest[0] != "--" {
		switch signal = rest[0]; signal {
		case "-l", "-L":
			return nil
		case "-s", "-n":
			rest = rest[min(2, len(rest)):]
		default:
			rest = rest[1:]
		}
	}
	if len(rest) > 0 && rest[0] == "--" {
		rest = rest[1:]
	}
	refusal := func(target, why string) *Refusal {
		return &Refusal{Op: "signal", Path: target, Why: why,
			Instead: `Name the processes one by one: kill PID, kill "$!" after starting each, or kill %1. A group may be signalled ` +
				"only by the command line that started the job leading it: kill -- -$!."}
	}
	const everything = "-1 stands for every process of this account: the owner's apps, this session and every other agent's."
	// Alone it is read as a signal and nothing is sent; it is refused
	// too, being what is left of a kill of everything.
	if signal == "-1" && len(rest) == 0 {
		return refusal("-1", everything)
	}
	for _, target := range rest {
		word := strings.TrimLeft(target, " \t\n\v\f\r")
		if !killNumber.MatchString(word) {
			continue // a job, or a word kill rejects
		}
		switch n, err := strconv.ParseInt(word, 10, 32); {
		case err != nil:
			return refusal(target, "It is too large to be a process ID, and kill would cut it down to another number, which can be -1.")
		case n > 0:
		case n == -1:
			return refusal(target, everything)
		case n == 0:
			return refusal(target, "0 stands for the process group safesh itself runs in, which this command line did not start and which may hold the harness and other work.")
		default:
			s.mu.Lock()
			_, ours := s.jobOfPID[strconv.FormatInt(-n, 10)]
			s.mu.Unlock()
			if !ours {
				return refusal(target, "It is a process group this command line did not start.")
			}
		}
	}
	return nil
}

// killArgs gives a kill of process IDs, which the library's builtin does
// not take, to /bin/kill. A kill of jobs alone stays with the builtin.
func killArgs(args []string) []string {
	rest, signal := args[1:], ""
	if len(rest) > 0 && len(rest[0]) > 1 && rest[0][0] == '-' && rest[0] != "--" {
		switch opt := rest[0][1:]; opt {
		case "l", "L":
			return args
		case "s", "n":
			if len(rest) < 2 {
				return args
			}
			signal, rest = rest[1], rest[2:]
		default:
			signal, rest = opt, rest[1:]
		}
	}
	if len(rest) > 0 && rest[0] == "--" {
		rest = rest[1:]
	}
	var jobs, pids []string
	for _, target := range rest {
		switch {
		case processID.MatchString(target):
			pids = append(pids, target)
		case strings.HasPrefix(target, "%") || jobName.MatchString(target):
			jobs = append(jobs, target)
		default:
			return args // the builtin says what is wrong with it
		}
	}
	if len(pids) == 0 {
		return args
	}
	system := []string{"/bin/kill"}
	if signal != "" {
		system = append(system, "-"+strings.TrimPrefix(strings.ToUpper(signal), "SIG"))
	}
	system = append(append(system, "--"), pids...)
	if len(jobs) == 0 {
		return system
	}
	quote := func(words []string) string {
		var b strings.Builder
		for _, w := range words {
			q, err := syntax.Quote(w, syntax.LangBash)
			if err != nil {
				q = "''"
			}
			b.WriteString(q + " ")
		}
		return b.String()
	}
	builtin := []string{"kill"}
	if signal != "" {
		builtin = append(builtin, "-s", signal)
	}
	return []string{"eval", quote(append(builtin, jobs...)) + "; " + quote(system)}
}

// startReporting starts a job's program as the library's own handler
// does, and reports its process ID. next takes a file the kernel will not
// execute (a script with no #! line), which is not one process.
func startReporting(next interp.ExecHandlerFunc, report func(int)) interp.ExecHandlerFunc {
	return func(ctx context.Context, args []string) error {
		hc := interp.HandlerCtx(ctx)
		path, err := interp.LookPathDir(hc.Dir, hc.Env, args[0])
		if err != nil {
			report(0)
			return next(ctx, args)
		}
		cmd := exec.CommandContext(ctx, path)
		cmd.Args, cmd.Env, cmd.Dir = args, exported(hc.Env), hc.Dir
		cmd.Stdin, cmd.Stdout, cmd.Stderr = hc.Stdin, hc.Stdout, hc.Stderr
		cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
		cmd.WaitDelay = 2 * time.Second
		if err := cmd.Start(); err != nil {
			report(0)
			if errors.Is(err, syscall.ENOEXEC) {
				return next(ctx, args)
			}
			fmt.Fprintf(hc.Stderr, "%v\n", err)
			return interp.ExitStatus(127)
		}
		report(cmd.Process.Pid)
		err = cmd.Wait()
		var failed *exec.ExitError
		switch {
		case errors.As(err, &failed):
			if status, ok := failed.Sys().(syscall.WaitStatus); ok && status.Signaled() {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				return interp.ExitStatus(128 + status.Signal())
			}
			return interp.ExitStatus(failed.ExitCode())
		case errors.Is(err, exec.ErrWaitDelay):
			return nil
		}
		return err
	}
}

// exported is the environment a program gets: the variables that are set
// and exported, the last of a name winning.
func exported(env expand.Environ) []string {
	values := map[string]string{}
	for name, vr := range env.Each {
		switch {
		case vr.IsSet() && vr.Exported && vr.Kind == expand.String:
			values[name] = vr.String()
		case vr.IsSet() || !vr.Local:
			delete(values, name)
		}
	}
	out := make([]string, 0, len(values))
	for name, value := range values {
		out = append(out, name+"="+value)
	}
	slices.Sort(out)
	return out
}
