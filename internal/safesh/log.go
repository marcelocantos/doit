// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Event is one line of the log.
type Event struct {
	Time string `json:"ts"`
	PID  int    `json:"pid"`
	// Kind is "run" (one per invocation, written when the status is
	// given), "left-running" and "finished" (work still going at that
	// moment, and its end), "refused" (a policy refusal),
	// "unguarded" (a self-sandboxing program started outside the kernel
	// guard), "passthrough" (a harness command the owner listed, run by
	// the system shell as it is) or "grant" (an opening given or taken
	// back).
	Kind    string   `json:"event"`
	Dir     string   `json:"cwd,omitempty"`
	Command string   `json:"command,omitempty"`
	Argv    []string `json:"argv,omitempty"`
	Op      string   `json:"op,omitempty"`
	Path    string   `json:"path,omitempty"`
	Why     string   `json:"why,omitempty"`
	Harness string   `json:"harness,omitempty"`
	Exit    *int     `json:"exit,omitempty"`
	Millis  *int64   `json:"ms,omitempty"`
	Started int      `json:"programs,omitempty"`
	// Grants are the granted paths in force when the command ran.
	Grants []string `json:"grants,omitempty"`
}

// Log appends events to a file as JSON lines. The file belongs outside
// every folder the policy lets a command write: the interpreter, which
// is not sandboxed, can append to it, and nothing it starts can.
//
// A nil *Log drops events. A log that cannot be written never stops a
// command.
type Log struct {
	Path string
	mu   sync.Mutex
}

// Append writes e as one line, in one write, so concurrent shells do
// not interleave.
func (l *Log) Append(e Event) {
	if l == nil || l.Path == "" {
		return
	}
	e.Time = time.Now().UTC().Format(time.RFC3339Nano)
	e.PID = os.Getpid()
	if len(e.Command) > 2000 {
		e.Command = e.Command[:2000] + "…"
	}
	line, err := json.Marshal(e)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(l.Path), 0o700); err != nil {
		return
	}
	f, err := os.OpenFile(l.Path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	f.Write(append(line, '\n'))
}
