// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

// Command safesh is a bash-compatible shell for agents that enforces
// file safety itself and starts every program inside a kernel write
// guard. PROTOTYPE: see docs/safesh.md.
//
//	safesh -c 'command' [name [args]]   as bash -c (also -lc, -l -c, -ec)
//	safesh script [args]                run a script
//	safesh                              read the script from standard input
//	safesh --prefix 'command'           the form of CLAUDE_CODE_SHELL_PREFIX
//	safesh --explain                    what the policy allows from here
//	safesh --check                      read the owner's files and report faults:
//	                                    status 0 ok, 1 warnings, 3 the guard
//	                                    cannot be relied on
//	safesh --default-folders            print the built-in folder list
//	safesh --default-policy             print the built-in policy file
//	safesh --grant --path P --minutes N --reason R --by WHO [--remove]
//	                                    open P for a while (owner or Overseer)
//	safesh --grants                     list the grants in force
//	safesh --revoke --path P            take a grant back
//	safesh --may-write PATH...          would the policy let a command write here?
//	safesh --guard-mark                 print the file that marks the guard for cv
//
// Each command line runs in a second safesh, so that what it leaves
// running is finished after the status is given (line.go).
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/marcelocantos/doit/internal/safesh"
)

var version = "prototype"

// filesRoot replaces the owner's files in a build made for a test
// (-ldflags "-X main.filesRoot=/dir", which then holds folders.yaml,
// policy.yaml and grants/). It is fixed when the binary is built. No
// flag and no variable does the same at run time, because an agent's
// command can set both.
var filesRoot string

// passThrough replaces this process with the system shell running a
// harness command. A test replaces it.
//
// The command is the owner's text and so must everything else be that
// decides what it does: no startup file, a fixed PATH, and none of the
// variables that make a shell or an interpreter load code.
var passThrough = func(command string, env []string) error {
	return syscall.Exec("/bin/bash", []string{"bash", "--noprofile", "--norc", "-c", command}, env)
}

// runShell interprets a command. A test replaces it.
var runShell = safesh.Run

// guardAnswersFlag makes safesh print what the kernel says to the two
// questions of safesh.GuardMark, and nothing else. `safesh --check` runs
// itself with it inside the guard's own profile.
const guardAnswersFlag = "--guard-mark-answers"

// markAnswers starts self inside profile and returns the kernel's two
// answers as that process got them. A test replaces it.
var markAnswers = func(profile, self string) (string, error) {
	out, err := exec.Command(safesh.SandboxExec, "-p", profile, self, guardAnswersFlag).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// insideGuard and ownAnswers ask the kernel about this process. A test
// replaces them.
var (
	insideGuard = safesh.InsideGuard
	ownAnswers  = safesh.GuardAnswers
)

// checkFaultStatus is the status of a --check that found the guard
// cannot be relied on. The launcher starts no session on it.
const checkFaultStatus = 3

// guardMarked reports whether the two answers are the ones cv takes for
// safesh's guard.
func guardMarked(answers string) bool {
	return answers == "EPERM EACCES" || answers == "EPERM created"
}

// inheritedFault says what is wrong when this process is already inside
// a sandbox, or "" when that sandbox is safesh's own guard. Inside any
// other, programs get that sandbox and no guard of safesh's, and the
// mark cannot be checked.
func inheritedFault() string {
	probe, mark := ownAnswers()
	if guardMarked(probe + " " + mark) {
		return ""
	}
	return fmt.Sprintf("this check ran inside a sandbox that is not safesh's guard (creating %s and %s answered %q, not \"EPERM EACCES\"), "+
		"so programs would get that sandbox and no guard of safesh's own, and the mark cv looks for cannot be checked. Start the session outside it",
		safesh.GuardProbe, safesh.GuardMark, probe+" "+mark)
}

// markFault says what is wrong with the guard's mark, or "" when a
// program inside the guard gets the two answers cv takes for safesh's.
// With any other answer cv would hand a job submitted from under safesh
// to its daemon unmarked, and the job would run outside the guard.
func markFault(policy *safesh.Policy, self string) string {
	got, err := markAnswers(policy.Profile(nil), self)
	if err == nil && guardMarked(got) {
		return ""
	}
	if err != nil {
		got = strings.TrimSpace(got + " (" + err.Error() + ")")
	}
	return fmt.Sprintf("the kernel does not mark this guard for cv: creating %s and %s inside it answered %q, not \"EPERM EACCES\". "+
		"A job that a command under safesh submits with cv -d would run outside the guard; do not use cv from under safesh until this is fixed",
		safesh.GuardProbe, safesh.GuardMark, got)
}

func main() {
	detach = true
	os.Exit(run(os.Args))
}

func run(argv []string) int {
	args := argv[1:]
	// Set by safesh itself on the process that runs a line; see line.go.
	var line *os.File
	if len(args) > 0 {
		if f, ok := joinLine(args[0]); ok {
			line, args = f, args[1:]
		}
	}
	// Set by safesh itself when a command starts a shell; see NestedFlag.
	// A nested shell says its refusals to the shell that started it,
	// on the channel that shell gave it, so that no command line can
	// hide one by throwing away an exit status or standard error.
	nested, report := false, (*os.File)(nil)
	if len(args) > 0 {
		if nested, report = safesh.NestedChannel(args[0]); nested {
			args = args[1:]
		}
	}
	var from safesh.Handover
	if nested && len(args) > 0 {
		if h, ok := safesh.ReadHandover(args[0]); ok {
			from, args = h, args[1:]
		}
	}
	refused := func(message string) int {
		if !safesh.SendRefusal(reportWriter(report), message) {
			fmt.Fprint(os.Stderr, message)
		}
		return safesh.RefusedStatus
	}
	if len(args) == 1 && args[0] == "--default-policy" {
		os.Stdout.Write(safesh.DefaultPolicyYAML)
		return 0
	}
	if len(args) == 1 && args[0] == "--default-folders" {
		os.Stdout.Write(safesh.DefaultFoldersYAML)
		return 0
	}
	// Answered before the owner's files are read, so cv can ask a safesh
	// whose policy is faulty, and from inside any sandbox.
	if len(args) == 1 && args[0] == "--guard-mark" {
		fmt.Println(safesh.GuardMark)
		return 0
	}
	if len(args) == 1 && args[0] == guardAnswersFlag {
		probe, mark := safesh.GuardAnswers()
		fmt.Println(probe, mark)
		return 0
	}
	home, err := safesh.AccountHome()
	if err != nil {
		fmt.Fprintln(os.Stderr, "safesh: no home folder:", err)
		return 2
	}
	files := safesh.OwnerFiles(home)
	if filesRoot != "" {
		files = safesh.Files{Folders: filepath.Join(filesRoot, "folders.yaml"), Policy: filepath.Join(filesRoot, "policy.yaml"),
			Grants: filepath.Join(filesRoot, "grants")}
	}
	var watch *safesh.Watch
	var policy *safesh.Policy
	if nested {
		watch, policy, err = safesh.NewNestedWatch(files, home, time.Now, from.Files)
	} else {
		watch, policy, err = safesh.NewWatch(files, home, time.Now)
	}
	if err != nil {
		// No policy, no shell: a weaker one is never put in its place.
		return refused(fmt.Sprintf("safesh: REFUSED, nothing was run: the owner's policy files cannot be used.\n"+
			"  %v\n  Every command will fail this way until the owner fixes them. Do not retry; tell the owner.\n", err))
	}
	dir, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, "safesh:", err)
		return 2
	}
	// The binary itself, not the name it was started by: a nested shell
	// is started by this path, and under the launcher the name is the
	// link safesh-prefix, which takes one word and no options.
	self, _ := os.Executable()
	self = safesh.RealPath(self)
	o := safesh.Options{
		Policy: policy, Watch: watch,
		Dir: dir, Env: os.Environ(),
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
		Self:      self,
		Inherited: insideGuard(),
		Log:       &safesh.Log{Path: policy.LogPath},
		Report:    reportWriter(report),
		From:      from,
	}

	var src string
	haveSrc := false
	prefixed := false
	if !nested && filepath.Base(argv[0]) == safesh.PrefixName {
		args = append([]string{"--prefix"}, args...)
	}
	for len(args) > 0 && !haveSrc {
		a := args[0]
		switch {
		case a == "--version":
			fmt.Println("safesh", version)
			if filesRoot != "" {
				fmt.Println("TEST BUILD: owner files fixed at", filesRoot)
			}
			return 0
		case a == "--explain":
			fmt.Print(o.Policy.Explain(dir))
			return 0
		case a == "--check":
			prune(nested || o.Inherited, files, o.Log)
			return check(policy, self, o.Inherited, o.Log)
		case a == "--grants":
			prune(nested || o.Inherited, files, o.Log)
			return listGrants(policy)
		case a == "--may-write":
			// A question, for a program that acts for a guarded command
			// from outside the guard (cv's job supervisor): would the
			// policy let a command write here? Each path is judged where
			// it leads, as a redirection onto it would be.
			if len(args) < 2 {
				fmt.Fprintln(os.Stderr, "usage: safesh --may-write PATH...")
				return 2
			}
			for _, path := range args[1:] {
				if !filepath.IsAbs(path) {
					path = filepath.Join(dir, path)
				}
				if r := policy.CheckWrite(safesh.RealPath(path)); r != nil {
					return refused(r.Message("write " + path))
				}
			}
			return 0
		case a == "--grant" || a == "--revoke":
			// An opening is given by the owner or the Overseer at their
			// own shell. A command safesh is running cannot: a shell it
			// starts is nested, and anything else it starts is inside
			// the kernel guard, which denies the grants folder anyway.
			if nested || o.Inherited {
				o.Log.Append(safesh.Event{Kind: "refused", Dir: dir, Argv: argv, Op: "grant", Why: "asked for from under safesh"})
				return refused("safesh: REFUSED: a grant is given by the owner or the Overseer, not by a command running under safesh.\n" +
					"  Say which path you need, for how long and why, and wait for it. Do not look for another way.\n")
			}
			prune(false, files, o.Log)
			return grant(a == "--revoke", args[1:], files, home, policy, o.Log)
		case a == "--prefix":
			// Claude Code hands its whole wrapped command as one word.
			if len(args) != 2 {
				fmt.Fprintln(os.Stderr, "safesh: --prefix takes the command as one argument")
				return 2
			}
			src, haveSrc, args = args[1], true, nil
			prefixed = true
			// A harness command the owner listed, whole. Never for a
			// shell a command started: see safesh.NestedFlag.
			if rule := policy.PassThroughFor(src); rule != nil && !nested {
				o.Log.Append(safesh.Event{Kind: "passthrough", Dir: dir, Command: src, Why: rule.Reason})
				if err := passThrough(src, safesh.PassThroughEnv(os.Environ())); err != nil {
					fmt.Fprintln(os.Stderr, "safesh: could not start /bin/bash for a pass-through command:", err)
					return 127
				}
				return 0 // only a test's stand-in returns
			}
		case a == "--login", a == "--noprofile", a == "--norc", a == "--posix":
			args = args[1:]
		case a == "-o" || a == "+o":
			if len(args) < 2 {
				return 2
			}
			o.Set = append(o.Set, a, args[1])
			args = args[2:]
		case a == "--":
			args = args[1:]
			goto script
		case len(a) > 1 && (a[0] == '-' || a[0] == '+') && a[1] != '-':
			command := false
			for _, f := range a[1:] {
				switch f {
				case 'c':
					command = true
				case 'l', 'i', 's': // environment is inherited; never interactive
				default:
					o.Set = append(o.Set, string(a[0])+string(f))
				}
			}
			args = args[1:]
			if command {
				if len(args) == 0 {
					fmt.Fprintln(os.Stderr, "safesh: -c: option requires an argument")
					return 2
				}
				src, haveSrc = args[0], true
				if len(args) > 1 {
					o.Name, o.Params = args[1], args[2:]
				}
				args = nil
			}
		default:
			goto script
		}
	}
script:
	// Run in a second process, before anything is read from standard input.
	if detach && line == nil {
		return startLine(argv, self, report)
	}
	if !haveSrc {
		var data []byte
		if len(args) > 0 {
			data, err = os.ReadFile(args[0])
			o.Name, o.Params = args[0], args[1:]
		} else {
			data, err = io.ReadAll(os.Stdin)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "safesh:", err)
			return 127
		}
		src = strings.TrimPrefix(string(data), "\ufeff")
	}

	// Refusals that came after earlier lines returned are told to an
	// agent's command line, not to a hook or an MCP server, which the
	// harness starts through the prefix too and whose words the agent
	// never reads; nor to a shell a command started, whose standard
	// error that command may throw away.
	o.TellLate = !nested && (!prefixed || safesh.Wrapped(src))

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if line != nil {
		o.LineDone = lineDone(line, func() { os.Exit(137) })
	}
	return runShell(ctx, src, o)
}

// prune deletes grant files that have run out, when safesh is run by
// the owner or the Overseer at their own shell, and logs each.
func prune(underSafesh bool, files safesh.Files, log *safesh.Log) {
	if underSafesh {
		return
	}
	for _, file := range safesh.PruneGrants(files, time.Now()) {
		log.Append(safesh.Event{Kind: "grant", Op: "expired", Path: file, Why: "the grant ran out; its file was deleted"})
	}
}

// reportWriter is the channel as the interface the shell takes, nil
// when there is none.
func reportWriter(report *os.File) io.Writer {
	if report == nil {
		return nil
	}
	return report
}

// check reports the policy in force and what is doubtful about it. The
// policy has loaded, so the faults that stop safesh are already ruled
// out; what is left is for the owner to weigh. The result goes to the
// log too, so a session's log says what it started with.
func check(policy *safesh.Policy, self string, inherited bool, log *safesh.Log) int {
	fmt.Printf("policy:       %s\nlog:          %s\nsafesh:       %s\n", policy.Source, policy.LogPath, self)
	fmt.Printf("pass-through: %d command(s)\nunguarded:    %d program rule(s), %d project command(s)\n",
		len(policy.PassThrough), len(policy.Unguarded), len(policy.Commands))
	report := policy.Check(self, os.Getenv("PATH"))
	// A fault is not the owner's to weigh: with it the guard is not
	// what a session would take it for.
	var fault string
	if !inherited {
		fault = markFault(policy, self)
	} else if fault = inheritedFault(); fault == "" {
		report.Notes = append(report.Notes, "this check ran inside safesh's guard: programs inherit it, and it carries the mark cv looks for")
	}
	for _, n := range report.Notes {
		fmt.Println("note:", n)
	}
	for _, w := range report.Warnings {
		fmt.Println("warning:", w)
	}
	status, verdict, found := 0, "ok", report.Warnings
	if len(report.Warnings) > 0 {
		status, verdict = 1, fmt.Sprintf("%d warning(s)", len(report.Warnings))
	}
	if fault != "" {
		fmt.Println("fault:", fault)
		status, verdict = checkFaultStatus, "FAULT, "+verdict
		found = append([]string{fault}, found...)
	}
	log.Append(safesh.Event{Kind: "check", Path: self, Exit: &status,
		Why: policy.Source + "; " + verdict + ": " + strings.Join(append(found, report.Notes...), " | ")})
	if status == 0 {
		fmt.Println("ok")
	}
	return status
}

func listGrants(policy *safesh.Policy) int {
	for _, g := range policy.Grants {
		what := "write"
		if g.Remove {
			what = "write and remove"
		}
		fmt.Printf("%s  %s  until %s  by %s  (%s)\n", g.Path, what, g.Until.Local().Format(time.RFC3339), g.GrantedBy, g.Reason)
	}
	for _, f := range policy.GrantFaults {
		fmt.Println("ignored:", f)
	}
	if len(policy.Grants)+len(policy.GrantFaults) == 0 {
		fmt.Println("no grants in force")
	}
	return 0
}

// grant gives or takes back a time-limited opening, and logs it.
func grant(revoke bool, args []string, files safesh.Files, home string, policy *safesh.Policy, log *safesh.Log) int {
	fs := flag.NewFlagSet("grant", flag.ContinueOnError)
	path := fs.String("path", "", "the file or folder to open (absolute, or ~/…)")
	minutes := fs.Int("minutes", 0, "how long, at most 1440")
	reason := fs.String("reason", "", "why")
	by := fs.String("by", "", "who gives it: owner or overseer")
	remove := fs.Bool("remove", false, "also let what is inside be removed and renamed")
	if err := fs.Parse(args); err != nil || *path == "" || fs.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "usage: safesh --grant --path P --minutes N --reason R --by WHO [--remove]\n       safesh --revoke --path P")
		return 2
	}
	real := safesh.OwnerPath(home, *path)
	if real == "" {
		fmt.Fprintf(os.Stderr, "safesh: %q is not an absolute path (or one starting with ~/)\n", *path)
		return 2
	}
	if revoke {
		taken := 0
		for _, g := range policy.Grants {
			if g.Path == real {
				if err := os.Remove(g.File); err != nil {
					fmt.Fprintln(os.Stderr, "safesh:", err)
					return 1
				}
				log.Append(safesh.Event{Kind: "grant", Op: "revoke", Path: g.Path, Why: g.Reason})
				fmt.Println("revoked:", g.Path)
				taken++
			}
		}
		if taken == 0 {
			fmt.Fprintln(os.Stderr, "safesh: no grant in force for", *path)
			return 1
		}
		fmt.Println("New programs and new redirections are refused from now, and a command line that holds a file open there\n" +
			"is stopped, with the programs safesh started directly; one started inside a nested shell may outlive\n" +
			"the stop. A program already running keeps the kernel profile\n" +
			"it started with until it exits (sandbox-exec cannot change it): stop it if it must not write.")
		return 0
	}
	if *reason == "" || *by == "" || *minutes <= 0 {
		fmt.Fprintln(os.Stderr, "safesh: a grant needs --minutes, --reason and --by")
		return 2
	}
	g, err := safesh.WriteGrant(files, home, time.Now(), real, *remove, time.Duration(*minutes)*time.Minute, *reason, *by)
	if err != nil {
		fmt.Fprintln(os.Stderr, "safesh:", err)
		return 1
	}
	what := "write"
	if g.Remove {
		what = "write and remove"
	}
	log.Append(safesh.Event{Kind: "grant", Op: what, Path: g.Path, Why: g.Reason,
		Command: "by " + g.GrantedBy + " until " + g.Until.Format(time.RFC3339)})
	fmt.Printf("granted: %s in %s until %s\n", what, g.Path, g.Until.Local().Format(time.RFC3339))
	return 0
}
