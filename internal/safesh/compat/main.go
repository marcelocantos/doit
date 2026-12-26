// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

// Command compat measures how many real agent commands safesh can
// interpret, without running any of them.
//
//	go run ./internal/safesh/compat sample.jsonl report.json
//
// Each line of the sample is {"src": "...", "cmd": "..."}. Every command
// is parsed and then interpreted dry: programs go to a fake that starts
// nothing and prints nothing, writes go nowhere, and the builtins that
// act on the machine are turned off. A command passes when it parses
// and the interpreter meets nothing it does not implement. Because the
// fake prints nothing, this checks that the shell language is covered,
// not that results match bash; the differential test in the package
// covers that for the constructs agents use.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/marcelocantos/doit/internal/safesh"
	"mvdan.cc/sh/v3/interp"
)

type item struct {
	Src string `json:"src"`
	Cmd string `json:"cmd"`
}

type result struct {
	item
	Verdict string `json:"verdict"` // pass, differs, syntax, unsupported, timeout, panic
	Detail  string `json:"detail,omitempty"`
	Refused bool   `json:"refused,omitempty"`
	Started int    `json:"started"`
}

// gaps are the interpreter's own words for something it does not do.
var gaps = regexp.MustCompile(`(?m)^(.*(unsupported|unhandled|not implemented|not supported).*)$`)

// knownGap matches features the interpreter accepts but does not
// implement as bash (or the zsh the agent expected) does.
var knownGap = regexp.MustCompile(`PIPESTATUS|\bpipestatus\b`)

var what = regexp.MustCompile(`what: .*`)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: compat sample.jsonl report.json")
		os.Exit(2)
	}
	in, err := os.Open(os.Args[1])
	check(err)
	var items []item
	sc := bufio.NewScanner(in)
	sc.Buffer(nil, 64<<20)
	for sc.Scan() {
		var it item
		check(json.Unmarshal(sc.Bytes(), &it))
		items = append(items, it)
	}
	check(sc.Err())

	dir, err := os.MkdirTemp("", "safesh-compat")
	check(err)
	defer os.Remove(dir)
	home, err := safesh.AccountHome()
	check(err)
	policy, err := safesh.Parse(safesh.DefaultFoldersYAML, safesh.DefaultPolicyYAML, home)
	check(err)
	null, err := os.Open(os.DevNull)
	check(err)

	results := make([]result, len(items))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i := range items {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			results[i] = try(items[i], policy, dir, home, null)
		}()
	}
	wg.Wait()

	counts := map[string]map[string]int{}
	for _, r := range results {
		for _, k := range []string{"all", r.Src} {
			if counts[k] == nil {
				counts[k] = map[string]int{}
			}
			counts[k]["total"]++
			counts[k][r.Verdict]++
			if r.Refused {
				counts[k]["refused"]++
			}
		}
	}
	var failures []result
	for _, r := range results {
		if r.Verdict != "pass" || r.Refused {
			failures = append(failures, r)
		}
	}
	sort.SliceStable(failures, func(i, j int) bool { return failures[i].Verdict < failures[j].Verdict })
	out, err := json.MarshalIndent(map[string]any{"counts": counts, "failures": failures}, "", " ")
	check(err)
	check(os.WriteFile(os.Args[2], out, 0o600))
	summary, _ := json.MarshalIndent(counts, "", " ")
	fmt.Println(string(summary))
}

func try(it item, policy *safesh.Policy, dir, home string, null *os.File) (res result) {
	res.item = it
	var mu sync.Mutex
	started := 0
	fake := func(ctx context.Context, args []string) error {
		mu.Lock()
		started++
		mu.Unlock()
		return nil
	}
	var stderr bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan result, 1)
	go func() {
		r := res
		defer func() {
			if p := recover(); p != nil {
				r.Verdict, r.Detail = "panic", fmt.Sprint(p)
			}
			done <- r
		}()
		status := safesh.Run(ctx, it.Cmd, safesh.Options{
			Policy: policy, Dir: dir,
			Env:   []string{"HOME=" + home, "PATH=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin", "TMPDIR=" + os.TempDir(), "USER=agent"},
			Stdin: null, Stdout: discard{}, Stderr: &lockedBuffer{b: &stderr},
			Exec:   interp.ExecHandlerFunc(fake),
			DryRun: true, Quiet: true, SkipLookup: true,
		})
		r.Verdict = "pass"
		text := stderr.String()
		switch {
		case status == 2 && bytes.Contains(stderr.Bytes(), []byte("safesh: syntax error")):
			r.Verdict, r.Detail = "syntax", firstLine(text)
		case gaps.MatchString(text):
			r.Verdict, r.Detail = "unsupported", gaps.FindString(text)
		}
		if r.Verdict == "pass" && knownGap.MatchString(it.Cmd) {
			r.Verdict, r.Detail = "differs", knownGap.FindString(it.Cmd)
		}
		if r.Refused = status == safesh.RefusedStatus; r.Refused {
			r.Detail += what.FindString(text)
		}
	}()
	select {
	case res = <-done:
	case <-time.After(4 * time.Second):
		res.Verdict = "timeout"
	}
	if ctx.Err() != nil && res.Verdict == "pass" {
		res.Verdict = "timeout"
	}
	mu.Lock()
	res.Started = started
	mu.Unlock()
	return res
}

func firstLine(s string) string {
	if i := bytes.IndexByte([]byte(s), '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

type lockedBuffer struct {
	mu sync.Mutex
	b  *bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.b.Len() > 1<<20 {
		return len(p), nil
	}
	return l.b.Write(p)
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "compat:", err)
		os.Exit(1)
	}
}
