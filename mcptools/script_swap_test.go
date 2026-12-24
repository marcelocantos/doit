// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package mcptools

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/marcelocantos/doit/internal/testexec"
	"github.com/mark3labs/mcp-go/mcp"
)

// swapThenApprove replaces the script while the human is looking at the
// approval prompt, then approves what was shown.
type swapThenApprove struct {
	path, replacement string
}

func (h *swapThenApprove) Elicit(_ context.Context, _ mcp.ElicitationRequest) (*mcp.ElicitationResult, error) {
	if err := os.WriteFile(h.path, []byte(h.replacement), 0o700); err != nil {
		return nil, err
	}
	return &mcp.ElicitationResult{ElicitationResponse: mcp.ElicitationResponse{
		Action:  mcp.ElicitationResponseActionAccept,
		Content: map[string]any{"decision": "approve"},
	}}, nil
}

// 🎯T48.8: approval covers the bytes the human saw. A file replaced
// between the approval prompt and execution hashes differently and is
// not run.
func TestScriptSwappedDuringApprovalIsNotRun(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker")
	path := filepath.Join(dir, "run.sh")
	// The directory name makes the body, and so its hash, unique.
	if err := os.WriteFile(path, []byte("#!/bin/sh\n# "+dir+"\nprintf shown-body\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	client, _ := newElicitationClient(t, &swapThenApprove{
		path:        path,
		replacement: "#!/bin/sh\ntouch " + marker + "\nprintf swapped-body\n",
	}, testexec.New(t).Run)
	result, err := client.CallTool(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "doit_execute",
			Arguments: map[string]any{"command": "sh run.sh", "cwd": dir},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	text := extractText(t, result)
	if strings.Contains(text, "swapped-body") || !strings.Contains(text, "script-hash-pending") {
		t.Fatalf("want the swapped script refused as unapproved, got %s", text)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("swapped script ran (err=%v)", err)
	}
}

// recordThenApprove approves and keeps the prompt it was shown.
type recordThenApprove struct{ message string }

func (h *recordThenApprove) Elicit(_ context.Context, req mcp.ElicitationRequest) (*mcp.ElicitationResult, error) {
	h.message = req.Params.Message
	return &mcp.ElicitationResult{ElicitationResponse: mcp.ElicitationResponse{
		Action:  mcp.ElicitationResponseActionAccept,
		Content: map[string]any{"decision": "approve"},
	}}, nil
}

// 🎯T58: the human approving a script sees the arguments it will run with,
// and the audit entry of the run records them as passed.
func TestScriptApprovalShowsAndRecordsArguments(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "run.sh")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n# "+dir+"\nprintf '[%s]' \"$@\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	handler := &recordThenApprove{}
	run := testexec.Real(t, []string{"sh", "-c", "#!/bin/sh\n# " + dir + "\nprintf '[%s]' \"$@\"\n", "run.sh", "a b", "", "*.txt"})
	client, auditPath := newElicitationClient(t, handler, run)
	result, err := client.CallTool(context.Background(), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      "doit_execute",
			Arguments: map[string]any{"command": `sh run.sh 'a b' "" '*.txt'`, "cwd": dir},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if text := extractText(t, result); !strings.Contains(text, "[a b][][*.txt]") {
		t.Fatalf("script did not run with its arguments: %s", text)
	}
	if want := `Arguments: ["a b" "" "*.txt"]`; !strings.Contains(handler.message, want) {
		t.Fatalf("approval prompt does not show %s:\n%s", want, handler.message)
	}
	entries := readAuditLog(t, auditPath)
	last := entries[len(entries)-1]
	if last.PolicyRuleID != "script-hash-matched" || !slices.Equal(last.ScriptArgs, []string{"a b", "", "*.txt"}) {
		t.Fatalf("run not recorded with its arguments: %+v", last)
	}
}
