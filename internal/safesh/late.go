// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package safesh

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// A refusal in work a command line left running comes after that line
// has returned: the harness has stopped reading, and safesh may already
// have let go of the standard streams. So it is also left in a file of
// the session's own, beside the log, and the session's next command line
// says it. The log's folder is outside every folder commands may write.

// lateFolder is the folder beside the log that holds the notices.
const lateFolder = "safesh-late"

// sessionVars name an agent session, in the order they are tried.
var sessionVars = []string{"CLAUDE_CODE_SESSION_ID", "CODEX_THREAD_ID", "CURSOR_TRACE_ID"}

// noSession is the key where the harness names no session. Its notices
// go to whichever such command line runs next, which each notice says
// enough about to be told apart.
const noSession = "no-session"

// noticeKept is how long a notice waits for its session to run another
// command line.
const noticeKept = 7 * 24 * time.Hour

// session is the key of the session this shell works for: the one it was
// handed, or else its environment's.
func (s *shell) session() string {
	if s.o.From.Session != "" {
		return fileSafe(s.o.From.Session)
	}
	return sessionKey(s.o.Env)
}

// fileSafe makes a session's name one that is a file name.
func fileSafe(value string) string {
	key := strings.Map(func(r rune) rune {
		if r == '-' || r == '_' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			return r
		}
		return '-'
	}, value)
	return key[:min(len(key), 128)]
}

// sessionKey names the session env belongs to, as a file name.
func sessionKey(env []string) string {
	for _, name := range sessionVars {
		for _, kv := range env {
			value, ok := strings.CutPrefix(kv, name+"=")
			if !ok || value == "" {
				continue
			}
			return fileSafe(value)
		}
	}
	return noSession
}

type notice struct {
	Time    string `json:"ts"`
	Dir     string `json:"cwd"`
	Command string `json:"command"`
	Refused string `json:"refused"`
}

func noticeFile(logPath, key string) string {
	return filepath.Join(filepath.Dir(logPath), lateFolder, key+".jsonl")
}

// leaveNotice keeps a refusal for the session's next command line.
func (s *shell) leaveNotice(message string) {
	if s.o.Log == nil || s.o.Log.Path == "" {
		return
	}
	command := s.command
	if len(command) > 300 {
		command = command[:300] + "…"
	}
	line, err := json.Marshal(notice{Time: time.Now().Format("15:04:05 on 2 Jan"), Dir: s.o.Dir, Command: command, Refused: message})
	if err != nil {
		return
	}
	file := noticeFile(s.o.Log.Path, s.session())
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		return
	}
	pruneNotices(filepath.Dir(file))
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	f.Write(append(line, '\n'))
}

// tellNotices says, once, the refusals left for this session.
func (s *shell) tellNotices() {
	if !s.o.TellLate || s.o.Log == nil || s.o.Log.Path == "" {
		return
	}
	file := noticeFile(s.o.Log.Path, s.session())
	// Taken by renaming, so that of two command lines only one says it.
	taken := file + "." + strconv.Itoa(os.Getpid())
	if os.Rename(file, taken) != nil {
		return
	}
	data, err := os.ReadFile(taken)
	os.Remove(taken)
	if err != nil {
		return
	}
	said := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		var n notice
		if json.Unmarshal([]byte(line), &n) != nil || n.Refused == "" || said[n.Refused] {
			continue
		}
		said[n.Refused] = true
		fmt.Fprintf(s.o.Stderr, "safesh: note: work that a command line of this session left running was refused after that line had returned\n"+
			"  (%s, in %s, command: %q):\n%s"+
			"  safesh stopped that work there; a program started inside a nested shell may still be running.\n"+
			"  This is about that earlier line, not the one running now.\n",
			n.Time, n.Dir, n.Command, n.Refused)
	}
}

// pruneNotices removes, from safesh's own folder of notices, those whose
// session has not come for them in noticeKept.
func pruneNotices(folder string) {
	entries, err := os.ReadDir(folder)
	if err != nil {
		return
	}
	for _, e := range entries {
		info, err := e.Info()
		if err == nil && info.Mode().IsRegular() && strings.Contains(e.Name(), ".jsonl") && time.Since(info.ModTime()) > noticeKept {
			os.Remove(filepath.Join(folder, e.Name()))
		}
	}
}
