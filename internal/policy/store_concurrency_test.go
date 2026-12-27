// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
)

// 🎯T44: writers in separate processes, released together, must not drop
// each other's entries (ported from fix/doit-safety).
func TestAppendEntriesAcrossProcesses(t *testing.T) {
	const processes = 6
	path := filepath.Join(t.TempDir(), "learned.yaml")
	var commands []*exec.Cmd
	var inputs []io.WriteCloser
	for i := range processes {
		cmd := exec.Command(os.Args[0], "-test.run=^TestStoreAppendProcessHelper$")
		cmd.Env = append(os.Environ(), "DOIT_STORE_HELPER="+path, fmt.Sprintf("DOIT_STORE_PREFIX=%d", i))
		input, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		output, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		cmd.Stderr = os.Stderr
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = input.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() })
		if line, err := bufio.NewReader(output).ReadString('\n'); err != nil || line != "ready\n" {
			t.Fatalf("helper readiness: %q %v", line, err)
		}
		commands = append(commands, cmd)
		inputs = append(inputs, input)
	}
	for _, input := range inputs {
		if _, err := io.WriteString(input, "start\n"); err != nil {
			t.Fatal(err)
		}
		if err := input.Close(); err != nil {
			t.Fatal(err)
		}
	}
	for _, cmd := range commands {
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := LoadStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != processes*storeHelperAppends {
		t.Fatalf("persisted %d entries, want %d", len(entries), processes*storeHelperAppends)
	}
}

const storeHelperAppends = 8

func TestStoreAppendProcessHelper(t *testing.T) {
	path := os.Getenv("DOIT_STORE_HELPER")
	if path == "" {
		return
	}
	fmt.Println("ready")
	if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	for i := range storeHelperAppends {
		id := fmt.Sprintf("%s-%d", os.Getenv("DOIT_STORE_PREFIX"), i)
		if _, err := AppendEntries(path, []PolicyEntry{makeEntry(id, "go")}); err != nil {
			t.Fatal(err)
		}
	}
}

// From origin/master (PR #48, Fable-5 finding F7, 🎯T44), kept when the two
// histories were merged: writers in one process, released together, must
// not drop each other's entries either.
func TestAppendEntries_ConcurrentNoLostUpdates(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "learned-policy.yaml")

	const n = 64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start // release all goroutines together to maximise contention
			entry := PolicyEntry{
				ID:       fmt.Sprintf("entry-%d", i),
				Decision: "deny",
				Match:    MatchCriteria{Cap: "rm"},
			}
			if _, err := AppendEntries(path, []PolicyEntry{entry}); err != nil {
				t.Errorf("AppendEntries %d: %v", i, err)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	got, err := LoadStore(path)
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	if len(got) != n {
		t.Fatalf("lost updates: persisted %d entries, want %d", len(got), n)
	}
}
