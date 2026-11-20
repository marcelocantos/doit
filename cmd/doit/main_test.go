// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mcpclient "github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
)

func TestServerUsesStartupDirectory(t *testing.T) {
	if config := os.Getenv("DOIT_TEST_SERVER_CONFIG"); config != "" {
		os.Args = []string{os.Args[0], "--config", config}
		os.Exit(run())
	}

	root, home := t.TempDir(), t.TempDir()
	config := filepath.Join(home, "config.yaml")
	if err := os.Mkdir(filepath.Join(root, ".doit"), 0700); err != nil {
		t.Fatal(err)
	}
	const manifest = "module example.test/fixture\n"
	for path, text := range map[string]string{
		config: "tiers:\n  write: true\naudit:\n  path: " + filepath.Join(home, "audit.jsonl") +
			"\npolicy:\n  level1_enabled: true\n  level2_enabled: false\n  level3_enabled: false\n",
		filepath.Join(root, ".doit", "config.yaml"): "tiers:\n  write: false\nrules:\n  mkdir:\n    reject_flags: [--parents]\n",
		filepath.Join(root, "go.mod"):               manifest,
	} {
		if err := os.WriteFile(path, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	stdio := transport.NewStdioWithOptions(os.Args[0], nil, []string{"-test.run=^TestServerUsesStartupDirectory$"},
		transport.WithCommandFunc(func(ctx context.Context, executable string, _ []string, args []string) (*exec.Cmd, error) {
			cmd := exec.CommandContext(ctx, executable, args...)
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "HOME="+home, "DOIT_TEST_SERVER_CONFIG="+config)
			return cmd, nil
		}))
	client := mcpclient.NewClient(stdio)
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Initialize(ctx, mcp.InitializeRequest{Params: mcp.InitializeParams{
		ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION,
		ClientInfo:      mcp.Implementation{Name: "doit-test", Version: "1"},
	}}); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		tool string
		args map[string]any
		want string
	}{
		{"doit_repo_read", map[string]any{"filename": "go.mod"}, manifest},
		{"doit_dry_run", map[string]any{"command": "mkdir --parents fixture"}, "Decision: deny (Level 1)"},
		{"doit_dry_run", map[string]any{"command": "go test ./..."}, "Decision: escalate"},
	} {
		result, err := client.CallTool(ctx, mcp.CallToolRequest{Params: mcp.CallToolParams{
			Name: tc.tool, Arguments: tc.args,
		}})
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Content) != 1 {
			t.Errorf("%s returned %d content blocks", tc.tool, len(result.Content))
			continue
		}
		text, ok := result.Content[0].(mcp.TextContent)
		if result.IsError || !ok || !strings.Contains(text.Text, tc.want) {
			t.Errorf("%s expected %q, got %q (error=%t)", tc.tool, tc.want, text.Text, result.IsError)
		}
	}
}
