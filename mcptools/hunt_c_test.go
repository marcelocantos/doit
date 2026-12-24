// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package mcptools

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	mcpclient "github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/marcelocantos/doit/engine"
	"github.com/marcelocantos/doit/internal/testexec"
)

// countingHandler answers every decision prompt with decision and
// declines everything else.
type countingHandler struct {
	calls    atomic.Int32
	decision atomic.Value // string
}

func (h *countingHandler) Elicit(_ context.Context, req mcp.ElicitationRequest) (*mcp.ElicitationResult, error) {
	h.calls.Add(1)
	schema, _ := req.Params.RequestedSchema.(map[string]any)
	props, _ := schema["properties"].(map[string]any)
	if d, _ := h.decision.Load().(string); d != "" {
		if _, ok := props["decision"]; ok {
			return &mcp.ElicitationResult{ElicitationResponse: mcp.ElicitationResponse{
				Action: mcp.ElicitationResponseActionAccept, Content: map[string]any{"decision": d}}}, nil
		}
	}
	return &mcp.ElicitationResult{ElicitationResponse: mcp.ElicitationResponse{Action: mcp.ElicitationResponseActionDecline}}, nil
}

// learningClient is an in-process MCP client on an engine with L1 and
// L2 on and L3 off; it returns the client and a working directory.
func learningClient(t *testing.T, h server.ElicitationHandler) (*mcpclient.Client, string) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(
		"audit:\n  path: "+filepath.Join(dir, "audit.jsonl")+"\n"+
			"policy:\n  level1_enabled: true\n  level2_enabled: true\n  level3_enabled: false\n"+
			"  level2_path: "+filepath.Join(dir, "learned.yaml")+"\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	// Allowed or not, nothing runs. "&& true" is the one line the human
	// approves in this file.
	fake := testexec.New(t).Expect(testexec.Sh("bash ok.sh && true")...)
	eng, err := engine.New(engine.Options{ConfigPath: cfgPath, RunCommand: fake.Run})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(eng.Close)
	srv := server.NewMCPServer("doit-test", "0", server.WithElicitation())
	Register(srv, eng)
	c := mcpclient.NewClient(transport.NewInProcessTransportWithOptions(srv, transport.WithElicitationHandler(h)))
	t.Cleanup(func() { c.Close() })
	ctx := context.Background()
	if err := c.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Initialize(ctx, mcp.InitializeRequest{Params: mcp.InitializeParams{
		ProtocolVersion: mcp.LATEST_PROTOCOL_VERSION, ClientInfo: mcp.Implementation{Name: "t", Version: "0"}}}); err != nil {
		t.Fatal(err)
	}
	return c, dir
}

func callText(t *testing.T, c *mcpclient.Client, tool string, args map[string]any) string {
	t.Helper()
	res, err := c.CallTool(context.Background(), mcp.CallToolRequest{Params: mcp.CallToolParams{Name: tool, Arguments: args}})
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	var b strings.Builder
	for _, ct := range res.Content {
		if tc, ok := ct.(mcp.TextContent); ok {
			b.WriteString(tc.Text)
		}
	}
	return b.String()
}

// Defect hunt C (2026-11-20), "U3 through MCP": one allow_always on a
// script command with an operator stored a prefix entry, and a later
// command line running the changed script ran it with no question. The
// exact learned allow closes it; kept as a regression test.
func TestHuntU3ThroughMCP(t *testing.T) {
	h := &countingHandler{}
	h.decision.Store("allow_always")
	c, dir := learningClient(t, h)
	script := filepath.Join(dir, "ok.sh")
	if err := os.WriteFile(script, []byte("echo approved-body\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	callText(t, c, "doit_execute", map[string]any{"command": "bash ok.sh && true", "cwd": dir})
	before := h.calls.Load()
	if err := os.WriteFile(script, []byte("echo never-approved-body\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	h.decision.Store("deny")
	out := callText(t, c, "doit_execute", map[string]any{"command": "bash ok.sh | cat", "cwd": dir})
	if strings.Contains(out, "never-approved-body") {
		t.Fatalf("a changed script ran on a learned allow: %s", out)
	}
	if h.calls.Load() == before {
		t.Fatalf("the human was not asked again: %s", out)
	}
}
