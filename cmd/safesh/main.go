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

func main() { os.Exit(run(os.Args)) }

func run(argv []string) int {
	home, err := os.UserHomeDir()
	if err != nil {
		fmt.Fprintln(os.Stderr, "safesh: no home folder:", err)
		return 2
	}
	dir, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, "safesh:", err)
		return 2
	}
	self, _ := os.Executable()
	o := safesh.Options{
		Policy: safesh.DefaultPolicy(home),
		Dir:    dir, Env: os.Environ(),
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
		Self:      self,
		Inherited: safesh.InsideGuard(),
		// Outside every folder a guarded program can write.
		Log: &safesh.Log{Path: filepath.Join(home, "Library", "Logs", "safesh", "safesh.jsonl")},
	}
	if p := os.Getenv("SAFESH_LOG"); p != "" {
		o.Log.Path = p // prototype only: lets a test keep its log in its own folder
	}

	var src string
	haveSrc := false
	args := argv[1:]
	if filepath.Base(argv[0]) == "safesh-prefix" {
		args = append([]string{"--prefix"}, args...)
	}
	for len(args) > 0 && !haveSrc {
		a := args[0]
		switch {
		case a == "--version":
			fmt.Println("safesh", version)
			return 0
		case a == "--explain":
			fmt.Print(o.Policy.Explain(dir))
			return 0
		case a == "--prefix":
			// Claude Code hands its whole wrapped command as one word.
			if len(args) != 2 {
				fmt.Fprintln(os.Stderr, "safesh: --prefix takes the command as one argument")
				return 2
			}
			src, haveSrc, args = args[1], true, nil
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
	return safesh.Run(ctx, src, o)
}
