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
//	safesh --check                      read the policy file and report faults
//	safesh --default-policy             print the built-in policy file
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/marcelocantos/doit/internal/safesh"
)

var version = "prototype"

// policyFile replaces the owner's policy file in a build made for a
// test (-ldflags "-X main.policyFile=/path"). It is fixed when the
// binary is built. No flag and no variable does the same at run time,
// because an agent's command can set both.
var policyFile string

// passThrough replaces this process with the system shell running a
// harness command. A test replaces it.
var passThrough = func(command string) error {
	return syscall.Exec("/bin/bash", []string{"bash", "-c", command}, os.Environ())
}

// runShell interprets a command. A test replaces it.
var runShell = safesh.Run

func main() { os.Exit(run(os.Args)) }

func run(argv []string) int {
	args := argv[1:]
	// Set by safesh itself when a command starts a shell; see NestedFlag.
	nested := len(args) > 0 && args[0] == safesh.NestedFlag
	if nested {
		args = args[1:]
	}
	if len(args) == 1 && args[0] == "--default-policy" {
		os.Stdout.Write(safesh.DefaultPolicyYAML)
		return 0
	}
	home, err := safesh.AccountHome()
	if err != nil {
		fmt.Fprintln(os.Stderr, "safesh: no home folder:", err)
		return 2
	}
	path := filepath.Join(home, safesh.PolicyFileName)
	if policyFile != "" {
		path = policyFile
	}
	policy, err := safesh.LoadPolicy(path, home)
	if err != nil {
		// No policy, no shell: a weaker one is never put in its place.
		fmt.Fprintf(os.Stderr, "safesh: REFUSED, nothing was run: the owner's policy file cannot be used.\n"+
			"  %v\n  Every command will fail this way until the owner fixes the file. Do not retry; tell the owner.\n", err)
		return safesh.RefusedStatus
	}
	dir, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, "safesh:", err)
		return 2
	}
	self, _ := os.Executable()
	o := safesh.Options{
		Policy: policy,
		Dir:    dir, Env: os.Environ(),
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
		Self:      self,
		Inherited: safesh.InsideGuard(),
		Log:       &safesh.Log{Path: policy.LogPath},
	}

	var src string
	haveSrc := false
	if filepath.Base(argv[0]) == "safesh-prefix" {
		args = append([]string{"--prefix"}, args...)
	}
	for len(args) > 0 && !haveSrc {
		a := args[0]
		switch {
		case a == "--version":
			fmt.Println("safesh", version)
			if policyFile != "" {
				fmt.Println("TEST BUILD: policy file fixed at", policyFile)
			}
			return 0
		case a == "--explain":
			fmt.Print(o.Policy.Explain(dir))
			return 0
		case a == "--check":
			return check(policy, self, o.Inherited)
		case a == "--prefix":
			// Claude Code hands its whole wrapped command as one word.
			if len(args) != 2 {
				fmt.Fprintln(os.Stderr, "safesh: --prefix takes the command as one argument")
				return 2
			}
			src, haveSrc, args = args[1], true, nil
			// A harness command the owner listed, whole. Never for a
			// shell a command started: see safesh.NestedFlag.
			if rule := policy.PassThroughFor(src); rule != nil && !nested {
				o.Log.Append(safesh.Event{Kind: "passthrough", Dir: dir, Command: src, Why: rule.Reason})
				if err := passThrough(src); err != nil {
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

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	return runShell(ctx, src, o)
}

// check reports the policy in force and what is doubtful about it. The
// policy has loaded, so the faults that stop safesh are already ruled
// out; what is left is for the owner to weigh.
func check(policy *safesh.Policy, self string, inherited bool) int {
	fmt.Printf("policy:       %s\nlog:          %s\nsafesh:       %s\n", policy.Source, policy.LogPath, self)
	fmt.Printf("pass-through: %d command(s)\nunguarded:    %d program rule(s), %d project command(s)\n",
		len(policy.PassThrough), len(policy.Unguarded), len(policy.Commands))
	if inherited {
		fmt.Println("note: this check ran inside a sandbox; programs would inherit that one and get no guard of safesh's own")
	}
	warnings := policy.Check(self)
	for _, w := range warnings {
		fmt.Println("warning:", w)
	}
	if len(warnings) > 0 {
		return 1
	}
	fmt.Println("ok")
	return 0
}
