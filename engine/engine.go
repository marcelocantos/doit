// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

// Package engine provides the public API for doit's policy engine.
// External consumers (e.g. jevon) import this package to evaluate and
// execute commands through doit's three-level policy chain.
package engine

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marcelocantos/doit/internal/audit"
	"github.com/marcelocantos/doit/internal/cap"
	"github.com/marcelocantos/doit/internal/cap/builtin"
	"github.com/marcelocantos/doit/internal/config"
	doitctx "github.com/marcelocantos/doit/internal/context"
	"github.com/marcelocantos/doit/internal/llm"
	"github.com/marcelocantos/doit/internal/policy"
	"github.com/marcelocantos/doit/internal/script"
	"github.com/marcelocantos/doit/internal/shell"
	doitstar "github.com/marcelocantos/doit/internal/starlark"
)

// Options configures Engine creation.
type Options struct {
	// ConfigPath loads config from a specific file. Empty uses the default.
	ConfigPath string
	// ProjectRoot enables per-project config overlay. If set, the engine
	// looks for .doit/config.yaml in this directory and merges it with
	// the global config using tighten-only semantics.
	ProjectRoot string
	// DisableProjectAutoAllow keeps project discovery and config overlays
	// while requiring policy decisions for commands inferred from repo files.
	DisableProjectAutoAllow bool
	// RunCommand starts every command the engine runs and waits for it.
	// Nil means (*exec.Cmd).Run. Tests set it (see internal/testexec);
	// under go test a nil RunCommand panics instead of running anything.
	RunCommand func(*exec.Cmd) error
}

// Request describes a command to evaluate or execute.
type Request struct {
	Command       string            // shell command string (for sh -c) or space-joined args
	Args          []string          // parsed args (takes precedence over Command if non-empty)
	Justification string            // why the agent needs this command
	SafetyArg     string            // why the agent believes it's safe
	Cwd           string            // working directory
	Env           map[string]string // environment variables
	Approved      string            // approval token for escalated commands
	Retry         bool              // bypass config rules for this invocation
	// TimeoutSeconds bounds command runtime. When > 0, doit kills the
	// process on expiry (SIGKILL via context cancellation). Zero means
	// no timeout (default).
	TimeoutSeconds int
	// ExpectedDurationSeconds is the agent's estimate of how long the
	// command should take. Zero means not specified. Recorded in the
	// audit log alongside the actual duration so L1/L2 can learn and
	// flag mismatches.
	ExpectedDurationSeconds int
}

// Result is returned by Execute.
type Result struct {
	ExitCode       int
	Stdout         string
	Stderr         string
	PolicyLevel    int
	PolicyDecision string // "allow", "deny", "escalate", or "" if no policy
	PolicyReason   string
	PolicyRuleID   string
	EscalateToken  string // deprecated; escalations never issue approval tokens
	AuditSeq       uint64 // seq number of the audit entry written for this execution (0 if none was written)
	// AuditError is set when this request's audit record could not be
	// written. If the log was unusable before the command started, the
	// command did not run (ExitCode 1, Stderr says "not run"). If it broke
	// while the command ran, ExitCode is still the command's own.
	AuditError string
}

// EvalResult is returned by Evaluate (dry-run, no execution).
type EvalResult struct {
	Decision   string // "allow", "deny", "escalate"
	Level      int    // 1, 2, or 3
	Reason     string // human-readable explanation
	RuleID     string // which rule matched
	Bypassable bool   // true if the denial can be overridden by the user
	// ScriptApproval is non-nil when the engine detected a shell-script
	// invocation whose contents have not been approved. The caller
	// (typically the MCP handler) should show the content preview to
	// the user and, on approval, call Engine.ApproveScript before
	// invoking Execute.
	ScriptApproval *ScriptApprovalRequest
}

// ScriptApprovalRequest describes an unapproved script invocation
// surfaced to the caller for a user decision.
type ScriptApprovalRequest struct {
	Interpreter string // "bash" | "sh" | "zsh" | "direct"
	// InterpreterPath is the real path of the program that will run the
	// script: a file only root can change.
	InterpreterPath string
	Path            string // absolute resolved script path
	// ContentHash is the approval key, "sha256:<hex>" over the
	// interpreter's real path and the script bytes (script.ApprovalKey):
	// approving it approves these bytes for this interpreter only.
	ContentHash    string
	ContentPreview string // truncated preview for display
	SizeBytes      int64  // script size on disk
	// Args are the arguments this invocation passes to the script, after
	// quote removal and exactly as they will be passed. Approval is by
	// content; a later run with other arguments is not asked again.
	Args []string
}

// WorkSession represents an active work session where L3 evaluations
// accumulate context for faster, more informed decisions.
type WorkSession struct {
	ID          string        `json:"id"`
	Scope       string        `json:"scope"`
	Description string        `json:"description,omitempty"`
	StartedAt   time.Time     `json:"started_at"`
	Timeout     time.Duration `json:"timeout"`
}

// Expired returns true if the session has exceeded its timeout.
func (s *WorkSession) Expired() bool {
	return time.Since(s.StartedAt) > s.Timeout
}

// Engine wraps the doit policy chain, capability registry, and audit log.
type Engine struct {
	cfg        *config.Config
	reg        *cap.Registry
	logger     *audit.Logger
	policyL1   *policy.Level1
	policyL2   *policy.Level2
	policyL3   *policy.Level3
	tokenStore *policy.TokenStore
	storePath  string
	promoteCh  chan struct{}
	projectCtx *doitctx.ProjectContext // discovered project context (may be nil)

	projectRoot string // canonical host-selected project directory
	repoRoot    *os.Root

	scriptStore   *script.Store
	durationStore *policy.DurationStore

	// beforeScriptRun, when set by a test, runs after the script gate has
	// read and hashed a script and before its interpreter starts.
	beforeScriptRun func()

	// runCommandFn is Options.RunCommand.
	runCommandFn func(*exec.Cmd) error

	l1Mu      sync.RWMutex
	l2Mu      sync.RWMutex
	sessionMu sync.RWMutex
	session   *WorkSession
}

// EngineOption configures optional Engine parameters.
type EngineOption func(*Engine)

// WithLevel3 injects a pre-built Level3 engine and TokenStore.
// Useful for tests that supply a mock Prompter.
func WithLevel3(l3 *policy.Level3, ts *policy.TokenStore) EngineOption {
	return func(e *Engine) {
		e.policyL3 = l3
		if ts != nil {
			e.tokenStore = ts
		}
	}
}

// New creates an Engine from config. It initialises the capability registry,
// audit logger, and policy chain (L1/L2/L3) based on the config.
func New(opts Options, engineOpts ...EngineOption) (*Engine, error) {
	var (
		cfg *config.Config
		err error
	)
	if opts.ConfigPath != "" {
		cfg, err = config.LoadFrom(opts.ConfigPath)
	} else {
		cfg, err = config.Load()
	}
	if err != nil {
		return nil, fmt.Errorf("load config: %w", err)
	}

	// Per-project config overlay (tighten-only).
	var repoRoot *os.Root
	if opts.ProjectRoot != "" {
		rootPath, err := doitctx.ResolveProjectRoot(opts.ProjectRoot)
		if err != nil {
			return nil, err
		}
		repoRoot, err = os.OpenRoot(rootPath)
		if err != nil {
			return nil, fmt.Errorf("open project root: %w", err)
		}
		projCfg, err := config.LoadProjectFromRoot(repoRoot)
		if err != nil {
			return nil, errors.Join(fmt.Errorf("load project config: %w", err), repoRoot.Close())
		}
		cfg.MergeProject(projCfg)
	}

	reg := cap.NewRegistry()
	builtin.RegisterAll(reg)
	cfg.ApplyTiers(reg)
	cfg.ApplyRules(reg)

	// The engine always has a logger. A log that is unusable now refuses
	// each command with the reason until it is usable again; nothing runs
	// unaudited, and no restart is needed after a repair.
	logger, err := audit.NewLogger(cfg.Audit.Path, int64(cfg.Audit.MaxSizeMB)*1024*1024)
	if err != nil {
		if repoRoot != nil {
			err = errors.Join(err, repoRoot.Close())
		}
		return nil, fmt.Errorf("audit log: %w", err)
	}
	if err := logger.Check(); err != nil {
		fmt.Fprintf(os.Stderr, "doit: audit log %s: %v (commands are refused until it is usable)\n", cfg.Audit.Path, err)
	}

	e := &Engine{
		cfg:           cfg,
		runCommandFn:  opts.RunCommand,
		reg:           reg,
		logger:        logger,
		storePath:     cfg.Policy.Level2Path,
		promoteCh:     make(chan struct{}, 1),
		tokenStore:    policy.NewTokenStore(policy.DefaultTokenTTL),
		scriptStore:   script.NewStore(""),
		durationStore: policy.NewDurationStore(""),
	}

	if repoRoot != nil {
		e.repoRoot = repoRoot
		e.projectRoot = repoRoot.Name()
		e.projectCtx = doitctx.Discover(e.projectRoot)
	}

	if e.storePath == "" {
		e.storePath = policy.DefaultStorePath()
	}

	// L1: deterministic rules.
	if cfg.Policy.Level1Enabled {
		cfgRules := cfg.Rules
		if cfgRules == nil {
			cfgRules = config.DefaultRules()
		}
		var starlarkEval *doitstar.Evaluator
		if cfg.Policy.StarlarkRulesDir != "" {
			starRules, starErr := doitstar.LoadDir(cfg.Policy.StarlarkRulesDir)
			if starErr != nil {
				log.Printf("doit: engine: starlark rules: %v (continuing without starlark rules)", starErr)
			} else if len(starRules) > 0 {
				starlarkEval = doitstar.NewEvaluator(starRules)
				log.Printf("doit: engine: loaded %d starlark rules", len(starRules))
			}
		}
		e.policyL1 = policy.NewLevel1WithStarlark(cfgRules, starlarkEval)

		// Inject project-context-aware safe-command rules (🎯T13).
		if !opts.DisableProjectAutoAllow && e.projectCtx != nil && len(e.projectCtx.SafeCommands) > 0 {
			e.policyL1.AddProjectContextRules(
				string(e.projectCtx.Type),
				e.projectCtx.SafeCommands,
			)
		}
	}

	// L2: learned policy store.
	if cfg.Policy.Level2Enabled {
		entries, err := policy.LoadStore(e.storePath)
		if err != nil {
			log.Printf("doit: engine: failed to load learned policy: %v", err)
		} else {
			for _, ent := range entries {
				if ent.Approved && !ent.Review.NextReview.IsZero() && policy.NeedsReview(ent.Review.NextReview) {
					log.Printf("doit: learned policy %q is overdue for review (due %s)",
						ent.ID, ent.Review.NextReview.Format("2006-01-02"))
				}
			}
			e.policyL2 = policy.NewLevel2(entries)
		}
	}

	// L3: LLM gatekeeper via `claude -p` (two-tier fast + deep).
	//
	// Previously this used a persistent claudia Session per tier, kept
	// alive for the engine's lifetime and reset between evaluations
	// with /clear. That turned out to be structurally broken: /clear
	// rolls over Claude Code's session ID, creating a new JSONL file
	// that claudia's fixed-path tailer never sees, so every evaluation
	// after the first hung. Switching to one-shot `claude -p` per
	// evaluation removes both the /clear problem and the background
	// init race — L3 is available synchronously the moment NewEngine
	// returns, there is no "L3 policy engine not available" window,
	// and each prompt is stateless.
	if cfg.Policy.Level3Enabled {
		timeout := cfg.Policy.Level3TimeoutDuration()

		fastModel := cfg.Policy.Level3FastModel
		if fastModel == "" {
			fastModel = "sonnet"
		}
		fastClient := &llm.Client{
			Model:           fastModel,
			Timeout:         timeout,
			DisallowTools:   "Bash,Read,Write,Edit,Glob,Grep",
			SkipPermissions: true,
		}

		deepModel := cfg.Policy.Level3Model
		if deepModel == "" {
			deepModel = "opus"
		}
		if deepModel != fastModel {
			deepClient := &llm.Client{
				Model:           deepModel,
				Timeout:         timeout,
				DisallowTools:   "Bash,Read,Write,Edit,Glob,Grep",
				SkipPermissions: true,
			}
			e.policyL3 = policy.NewLevel3(fastClient, deepClient)
			log.Printf("doit: L3 ready (fast=%s, deep=%s)", fastModel, deepModel)
		} else {
			e.policyL3 = policy.NewLevel3(fastClient)
			log.Printf("doit: L3 ready (%s only)", fastModel)
		}
	}

	for _, opt := range engineOpts {
		opt(e)
	}

	return e, nil
}

// Close releases the pinned project directory and ends any active work session.
func (e *Engine) Close() {
	e.EndSession("") // end any active session
	if e.repoRoot != nil {
		e.repoRoot.Close()
	}
}

// StartSession begins a work session. During a session, the declared
// scope and description are prepended to every L3 prompt (via
// buildSessionPrefix in internal/policy/level3.go), giving the
// gatekeeper scope-aware context without requiring a persistent
// conversation. Returns the session ID or an error if L3 is not
// available.
//
// Prior versions primed a persistent claudia session here with a
// "WORK SESSION STARTED" message so subsequent evaluations would
// benefit from accumulated context. That was predicated on claudia's
// Session mode retaining state across calls; after the migration to
// one-shot `claude -p` the priming step is pointless (it evaluates
// and exits), so it's been removed. The session prefix still
// reaches every evaluation via level3.go's buildSessionPrefix.
func (e *Engine) StartSession(scope, description string, timeout time.Duration) (string, error) {
	if scope == "" {
		return "", fmt.Errorf("scope is required")
	}
	if timeout <= 0 {
		timeout = 30 * time.Minute
	}

	id := fmt.Sprintf("session-%d", time.Now().UnixMilli())

	ws := &WorkSession{
		ID:          id,
		Scope:       scope,
		Description: description,
		StartedAt:   time.Now(),
		Timeout:     timeout,
	}

	e.sessionMu.Lock()
	e.session = ws
	e.sessionMu.Unlock()

	log.Printf("doit: session started: %s (scope: %s, timeout: %v)", id, scope, timeout)
	return id, nil
}

// EndSession ends the work session with the given ID. If id is empty, ends
// any active session. Returns true if a session was ended.
//
// With the `claude -p` migration there is no persistent session state
// to tear down — ending a work session just clears the in-engine
// session struct so subsequent evaluations stop getting the session
// prefix prepended.
func (e *Engine) EndSession(id string) bool {
	e.sessionMu.Lock()
	ws := e.session
	if ws == nil || (id != "" && ws.ID != id) {
		e.sessionMu.Unlock()
		return false
	}
	e.session = nil
	e.sessionMu.Unlock()

	log.Printf("doit: session ended: %s", ws.ID)
	return true
}

// ActiveSession returns the current work session, or nil if none is active.
// Automatically expires sessions that have exceeded their timeout.
func (e *Engine) ActiveSession() *WorkSession {
	e.sessionMu.RLock()
	ws := e.session
	e.sessionMu.RUnlock()

	if ws == nil {
		return nil
	}

	if ws.Expired() {
		if e.EndSession(ws.ID) {
			log.Printf("doit: session auto-expired: %s", ws.ID)
		}
		return nil
	}

	return ws
}

// scriptGateOutcome describes the result of the pre-policy script-hash
// check. The outer script invocation is handled entirely by this gate
// (bypassing L1/L2/L3) when applicable; commands that are not script
// invocations fall through to normal policy.
type scriptGateOutcome struct {
	Applicable bool                   // the command is a recognised script invocation
	Approved   bool                   // Applicable && content hash is in the approval store
	Invocation *script.Invocation     // non-nil when Applicable
	Hash       string                 // content hash when Applicable
	Argv       []string               // runs exactly the hashed bytes, with the script path as $0
	Approval   *ScriptApprovalRequest // non-nil when Applicable && !Approved
	Err        error                  // set when detection or hashing failed
	// ArgBlock is set when an approved script's arguments are not an
	// allow. A permanent L1 deny of a suffix, a nested script the gate
	// refuses, or an argument script that has not been approved. The
	// outer approval does not override it, just as a human token does
	// not override a non-bypassable deny (see evaluatePolicy).
	ArgBlock *EvalResult
}

// runScriptGate inspects req and returns the outcome of the
// content-hash gate. Never returns nil; check fields to interpret.
func (e *Engine) runScriptGate(req Request) scriptGateOutcome {
	command := req.command()
	if command == "" {
		return scriptGateOutcome{}
	}
	inv, err := script.Detect(command, req.Cwd)
	if err != nil {
		return scriptGateOutcome{Applicable: true, Err: err}
	}
	if inv == nil {
		return scriptGateOutcome{}
	}

	// Read the file once. These bytes are previewed, hashed, approved
	// and run; the path is not read again. The approval is for these
	// bytes run by this interpreter (its resolved, root-owned path).
	body, _, err := script.Read(inv.ResolvedPath)
	if err != nil {
		return scriptGateOutcome{Applicable: true, Invocation: inv, Err: err}
	}
	hash := script.ApprovalKey(inv.InterpreterPath, body)
	argv, err := inv.Command(body)
	if err != nil {
		return scriptGateOutcome{Applicable: true, Invocation: inv, Hash: hash, Err: err}
	}

	existing, err := e.scriptStore.Lookup(hash)
	if err != nil {
		return scriptGateOutcome{Applicable: true, Invocation: inv, Hash: hash, Err: err}
	}
	if existing != nil {
		return scriptGateOutcome{
			Applicable: true,
			Approved:   true,
			Invocation: inv,
			Hash:       hash,
			Argv:       argv,
			// A wrapper that runs "$@", shifts, execs, or nests another
			// script runs these words. Judge them before the approval
			// becomes an allow.
			ArgBlock: e.scriptArgBlock(inv, req.Cwd),
		}
	}

	return scriptGateOutcome{
		Applicable: true,
		Invocation: inv,
		Hash:       hash,
		Approval: &ScriptApprovalRequest{
			Interpreter:     inv.Interpreter,
			InterpreterPath: inv.InterpreterPath,
			Path:            inv.ResolvedPath,
			ContentHash:     hash,
			ContentPreview:  script.PreviewBytes(body),
			SizeBytes:       int64(len(body)),
			Args:            inv.Args,
		},
	}
}

// scriptGateDenialResult builds an EvalResult or Result-shaped denial
// from a script-gate error (detection or hashing failure).
func scriptGateDenyReason(outcome scriptGateOutcome) string {
	return fmt.Sprintf("script-hash gate: %v", outcome.Err)
}

// maxScriptArgDepth bounds how far an argument command may nest script
// invocations. Past it the gate denies: the walk has to end, and a chain
// this deep is not a command that can be finished judging.
const maxScriptArgDepth = 32

// scriptArgBlock reports why an approved script's arguments are not an
// allow, or nil when they are. The body is not read. Every suffix of the
// argument list is a candidate command: shift drops a prefix, exec's "--"
// is not the command, and a nested "bash file args" is the script gate's
// own question again. An argument that is not valid shell is a filename,
// not a command, and is left alone.
func (e *Engine) scriptArgBlock(inv *script.Invocation, cwd string) *EvalResult {
	if inv == nil {
		return nil
	}
	return e.judgeArgSuffixes(inv.Args, cwd, 0)
}

func (e *Engine) judgeArgSuffixes(args []string, cwd string, depth int) *EvalResult {
	if depth > maxScriptArgDepth {
		return scriptArgDeny("script-hash-error", "script-hash gate: argument command nests scripts too deeply to judge")
	}
	for i := range args {
		if ev := e.argumentCommand(args[i:], cwd, depth); ev != nil {
			return ev
		}
	}
	for _, arg := range args {
		if ev := e.argumentText(arg, cwd); ev != nil {
			return ev
		}
	}
	return nil
}

// argumentCommand judges one candidate command: the words the shell
// would pass, then the script gate if those words are a script
// invocation. A path that is not a script file is an argument. An
// interpreter invocation the gate cannot accept (bash -c, a missing
// script, an option the gate does not run) is the gate's refusal.
func (e *Engine) argumentCommand(args []string, cwd string, depth int) *EvalResult {
	if len(args) == 0 {
		return nil
	}
	cmd := quoteWords(args)
	if p := e.permanentDeny(cmd, cwd); p != nil {
		return permanentEval(p)
	}
	inv, err := script.Detect(cmd, cwd)
	if err != nil {
		if shellArgBase(args[0]) {
			return scriptArgDeny("script-hash-error", scriptGateDenyReason(scriptGateOutcome{Err: err}))
		}
		return nil
	}
	if inv == nil {
		return e.sourcedScript(args, cwd, depth)
	}
	return e.nestedScript(inv, cwd, depth)
}

// sourcedScript re-applies the gate when the candidate command is "."
// or source. The file is the next word; the words after it are the
// positional parameters the shell sets. A name that is not a script
// file is an ordinary argument.
func (e *Engine) sourcedScript(args []string, cwd string, depth int) *EvalResult {
	if len(args) < 2 || (args[0] != "." && args[0] != "source") {
		return nil
	}
	file := args[1]
	if file == "" || strings.HasPrefix(file, "-") {
		return nil
	}
	if !strings.HasPrefix(file, "/") && !strings.HasPrefix(file, "./") && !strings.HasPrefix(file, "../") {
		file = "./" + file
	}
	return e.argumentCommand(append([]string{file}, args[2:]...), cwd, depth+1)
}

// nestedScript is the script gate applied to a script invocation found
// in an argument command. An unapproved script is the same pending
// result a direct run would be. An approved one's arguments are judged
// again, including each suffix.
func (e *Engine) nestedScript(inv *script.Invocation, cwd string, depth int) *EvalResult {
	body, _, err := script.Read(inv.ResolvedPath)
	if err != nil {
		return scriptArgDeny("script-hash-error", scriptGateDenyReason(scriptGateOutcome{Err: err}))
	}
	hash := script.ApprovalKey(inv.InterpreterPath, body)
	if _, err := inv.Command(body); err != nil {
		return scriptArgDeny("script-hash-error", scriptGateDenyReason(scriptGateOutcome{Err: err}))
	}
	existing, err := e.scriptStore.Lookup(hash)
	if err != nil {
		return scriptArgDeny("script-hash-error", scriptGateDenyReason(scriptGateOutcome{Err: err}))
	}
	if existing == nil {
		return &EvalResult{
			Decision:   "escalate",
			Level:      0,
			Reason:     "unapproved script content — requires user review",
			RuleID:     "script-hash-pending",
			Bypassable: true,
			ScriptApproval: &ScriptApprovalRequest{
				Interpreter:     inv.Interpreter,
				InterpreterPath: inv.InterpreterPath,
				Path:            inv.ResolvedPath,
				ContentHash:     hash,
				ContentPreview:  script.PreviewBytes(body),
				SizeBytes:       int64(len(body)),
				Args:            inv.Args,
			},
		}
	}
	return e.judgeArgSuffixes(inv.Args, cwd, depth+1)
}

// argumentText judges one argument that contains a blank as command
// text (eval of "$1", or the word as written). Text that is not valid
// shell is left alone. A deny that exists only because a word is not
// known until the shell runs is not applied here: that is 🎯T69's
// class, which the owner has not accepted, and on one argument's text
// it refuses ordinary sentences ("$1 == 2", "$VERSION released"). A
// deny of the literal words still stands.
func (e *Engine) argumentText(arg, cwd string) *EvalResult {
	if !strings.ContainsAny(arg, " \t\n") {
		return nil
	}
	if _, err := shell.Parse(arg); err != nil {
		return nil
	}
	p := e.permanentDeny(arg, cwd)
	if p == nil || unknownWordDenial(p) {
		return nil
	}
	return permanentEval(p)
}

// unknownWordDenial reports a permanent deny whose reason is that a
// word's value is not known until the shell runs (denyUnknown in the
// rm rule, including the wildcard it uses for an alias or PS4).
func unknownWordDenial(p *policy.Result) bool {
	return strings.Contains(p.Reason, "not known until the shell runs")
}

func shellArgBase(name string) bool {
	switch filepath.Base(name) {
	case "bash", "sh", "zsh":
		return true
	default:
		return false
	}
}

func scriptArgDeny(rule, reason string) *EvalResult {
	return &EvalResult{Decision: "deny", Reason: reason, RuleID: rule}
}

// permanentDeny is the question evaluatePolicy asks under a human token:
// bypassable rules yield, a non-bypassable deny does not.
func (e *Engine) permanentDeny(command, cwd string) *policy.Result {
	if strings.TrimSpace(command) == "" {
		return nil
	}
	e.l1Mu.RLock()
	l1 := e.policyL1
	e.l1Mu.RUnlock()
	if l1 == nil {
		return nil
	}
	res := l1.Evaluate(&policy.Request{Command: command, Cwd: cwd, Retry: true})
	if res != nil && res.Decision == policy.Deny && !res.Bypassable {
		return res
	}
	return nil
}

func permanentEval(res *policy.Result) *EvalResult {
	if res == nil {
		return nil
	}
	return &EvalResult{
		Decision:   res.Decision.String(),
		Level:      res.Level,
		Reason:     res.Reason,
		RuleID:     res.RuleID,
		Bypassable: res.Bypassable,
	}
}

// quoteWords renders args as one shell command whose words are args.
func quoteWords(args []string) string {
	parts := make([]string, len(args))
	for i, a := range args {
		parts[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(parts, " ")
}

// Evaluate runs the policy chain without executing the command.
// Returns the policy decision. Segment/tier analysis is a detail of the
// individual policy layers and is not surfaced at this level.
func (e *Engine) Evaluate(ctx context.Context, req Request) *EvalResult {
	args := req.args()

	if sg := e.runScriptGate(req); sg.Applicable {
		if sg.Err != nil {
			return &EvalResult{
				Decision: "deny",
				Level:    0,
				Reason:   scriptGateDenyReason(sg),
				RuleID:   "script-hash-error",
			}
		}
		if sg.Approved {
			if sg.ArgBlock != nil {
				return sg.ArgBlock
			}
			return &EvalResult{
				Decision: "allow",
				Level:    0,
				Reason:   "script content previously approved",
				RuleID:   "script-hash-approved",
			}
		}
		return &EvalResult{
			Decision:       "escalate",
			Level:          0,
			Reason:         "unapproved script content — requires user review",
			RuleID:         "script-hash-pending",
			Bypassable:     true,
			ScriptApproval: sg.Approval,
		}
	}

	result, _, _, _ := e.evaluatePolicy(ctx, args, req, false)
	if result == nil {
		return &EvalResult{
			Decision: "escalate",
			Level:    0,
			Reason:   "no policy engine configured or parse failed",
		}
	}
	return &EvalResult{
		Decision:   result.Decision.String(),
		Level:      result.Level,
		Reason:     result.Reason,
		RuleID:     result.RuleID,
		Bypassable: result.Bypassable,
	}
}

// handleScriptGate short-circuits Execute-style flows when the outer
// command is a shell-script invocation. Returns (result, true) when the
// script gate handled the request (denial, escalation, or approved run);
// returns (nil, false) when policy should proceed normally.
func (e *Engine) handleScriptGate(ctx context.Context, req Request, stdout, stderr io.Writer) (*Result, bool) {
	sg := e.runScriptGate(req)
	if !sg.Applicable {
		return nil, false
	}
	if sg.Err != nil {
		reason := scriptGateDenyReason(sg)
		if err := e.logScriptEvent(req, "deny", "script-hash-error", "", "", reason, 1); err != nil {
			reason += "; " + err.Error()
		}
		if stderr != nil {
			fmt.Fprintf(stderr, "doit: %s\n", reason)
		}
		return &Result{
			ExitCode:       1,
			Stderr:         fmt.Sprintf("doit: %s", reason),
			PolicyLevel:    0,
			PolicyDecision: "deny",
			PolicyReason:   reason,
			PolicyRuleID:   "script-hash-error",
		}, true
	}
	if !sg.Approved {
		reason := "unapproved script content — approve via doit_execute elicitation"
		if err := e.logScriptEvent(req, "escalate", "script-hash-pending", sg.Hash, sg.Invocation.ResolvedPath, reason, 1); err != nil {
			reason += "; " + err.Error()
		}
		if stderr != nil {
			fmt.Fprintf(stderr, "doit: policy: %s\n", reason)
		}
		return &Result{
			ExitCode:       1,
			Stderr:         fmt.Sprintf("doit: policy: %s", reason),
			PolicyLevel:    0,
			PolicyDecision: "escalate",
			PolicyReason:   reason,
			PolicyRuleID:   "script-hash-pending",
		}, true
	}

	// The approval covers these bytes with any arguments. It does not
	// cover a block on the command those arguments are, and nothing
	// is started.
	if ev := sg.ArgBlock; ev != nil {
		reason := ev.Reason
		hash, path := "", ""
		if sg.Invocation != nil {
			hash, path = sg.Hash, sg.Invocation.ResolvedPath
		}
		if ev.ScriptApproval != nil {
			hash, path = ev.ScriptApproval.ContentHash, ev.ScriptApproval.Path
		}
		if err := e.logScriptEvent(req, ev.Decision, ev.RuleID, hash, path, reason, 1); err != nil {
			reason += "; " + err.Error()
		}
		msg := reason
		if ev.Decision == "escalate" {
			msg = "policy: " + reason
		}
		if stderr != nil {
			fmt.Fprintf(stderr, "doit: %s\n", msg)
		}
		return &Result{
			ExitCode:       1,
			Stderr:         fmt.Sprintf("doit: %s", msg),
			PolicyLevel:    ev.Level,
			PolicyDecision: ev.Decision,
			PolicyReason:   reason,
			PolicyRuleID:   ev.RuleID,
		}, true
	}

	// Approved. Nothing runs unless its record can be written.
	if err := e.auditReady(); err != nil {
		reason := "not run: " + err.Error()
		if stderr != nil {
			fmt.Fprintf(stderr, "doit: %s\n", reason)
		}
		return &Result{
			ExitCode:       1,
			Stderr:         "doit: " + reason,
			PolicyLevel:    0,
			PolicyDecision: "allow",
			PolicyReason:   "script content previously approved",
			PolicyRuleID:   "script-hash-matched",
			AuditError:     err.Error(),
		}, true
	}
	_ = e.scriptStore.RecordUse(sg.Hash)

	ctx = policy.NewEvalContext(ctx, &policy.EvalInfo{
		Level:         0,
		Decision:      "allow",
		RuleID:        "script-hash-matched",
		Justification: req.Justification,
		SafetyArg:     req.SafetyArg,
	})

	var stdoutBuf, stderrBuf bytes.Buffer
	var outW io.Writer = &stdoutBuf
	var errW io.Writer = &stderrBuf
	if stdout != nil {
		outW = stdout
	}
	if stderr != nil {
		errW = stderr
	}
	exitCode, auditErr := e.runScriptCommand(ctx, req, sg, outW, errW)

	res := &Result{
		ExitCode:       exitCode,
		PolicyLevel:    0,
		PolicyDecision: "allow",
		PolicyReason:   "script content previously approved",
		PolicyRuleID:   "script-hash-matched",
		AuditError:     auditErr,
	}
	if stdout == nil {
		res.Stdout = stdoutBuf.String()
	}
	if stderr == nil {
		res.Stderr = stderrBuf.String()
	}
	return res, true
}

// runScriptCommand runs an approved script's hashed bytes and
// writes an audit entry that carries the script hash and path.
// Honours req.TimeoutSeconds the same way runShellCommand does. The
// second result reports a record that could not be written.
func (e *Engine) runScriptCommand(ctx context.Context, req Request, sg scriptGateOutcome, stdout, stderr io.Writer) (int, string) {
	cmdStr := req.command()

	ctx, cancel := withTimeoutIfSet(ctx, req.TimeoutSeconds)
	defer cancel()

	// Determine capture config.
	capSize := e.cfg.Audit.OutputExcerptBytes
	if capSize <= 0 {
		capSize = 4096
	}
	captureMode := e.cfg.Audit.CaptureOutput
	if captureMode == "" {
		captureMode = "on_failure"
	}

	// Script commands are never redacted (no registered capability).
	var capOut, capErr *captureWriter
	outW := stdout
	errW := stderr
	if captureMode != "never" {
		capOut = &captureWriter{cap: capSize}
		capErr = &captureWriter{cap: capSize}
		if stdout != nil {
			outW = io.MultiWriter(stdout, capOut)
		} else {
			outW = capOut
		}
		if stderr != nil {
			errW = io.MultiWriter(stderr, capErr)
		} else {
			errW = capErr
		}
	}

	if e.beforeScriptRun != nil {
		e.beforeScriptRun()
	}
	// The interpreter receives the approved bytes, not the path. It runs
	// from the root-owned path resolved when the script was detected,
	// never from a fresh PATH lookup; argv[0] is the name as written.
	cmd := exec.CommandContext(ctx, sg.Invocation.InterpreterPath, sg.Argv[1:]...)
	cmd.Args[0] = sg.Argv[0]
	configureProcessGroup(cmd)
	cmd.Stdout = outW
	cmd.Stderr = errW
	if req.Cwd != "" {
		cmd.Dir = req.Cwd
	}
	if req.Env != nil {
		cmd.Env = os.Environ()
		for k, v := range req.Env {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}

	start := time.Now()
	err := e.start(cmd)
	duration := time.Since(start)

	exitCode := 0
	errMsg := ""
	timedOut := false
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			timedOut = true
			exitCode = timeoutExitCode
			errMsg = fmt.Sprintf("timed out after %ds", req.TimeoutSeconds)
			fmt.Fprintf(errW, "doit: command timed out after %ds\n", req.TimeoutSeconds)
		} else {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				exitCode = exitErr.ExitCode()
			} else {
				exitCode = 2
				errMsg = err.Error()
				fmt.Fprintf(errW, "doit: %v\n", err)
			}
		}
	}

	// Attach excerpts when warranted.
	var stdoutExcerpt, stderrExcerpt string
	if capOut != nil {
		failure := exitCode != 0 || timedOut
		if shouldCapture(captureMode, failure) {
			stdoutExcerpt = capOut.excerpt()
			stderrExcerpt = capErr.excerpt()
		}
	}

	opts := &audit.LogOptions{
		PolicyLevel:   0,
		PolicyResult:  "allow",
		PolicyRuleID:  "script-hash-matched",
		Justification: req.Justification,
		SafetyArg:     req.SafetyArg,
		ScriptHash:    sg.Hash,
		ScriptPath:    sg.Invocation.ResolvedPath,
		ScriptArgs:    sg.Invocation.Args,
		TimedOut:      timedOut,
		ProjectRoot:   e.projectRoot,
		StdoutExcerpt: stdoutExcerpt,
		StderrExcerpt: stderrExcerpt,
	}
	if req.ExpectedDurationSeconds > 0 {
		opts.ExpectedDuration = float64(req.ExpectedDurationSeconds) * 1000.0
	}
	if _, err := e.logAudit(cmdStr, []string{sg.Invocation.Interpreter}, []string{"script"}, exitCode, errMsg, duration, req.Cwd, req.Retry, opts); err != nil {
		msg := ranUnrecorded(exitCode, err)
		fmt.Fprintf(errW, "doit: %s\n", msg)
		return exitCode, msg
	}
	return exitCode, ""
}

// logScriptEvent writes an audit entry for a script-gate denial or
// escalation. No command is executed; duration is 0.
func (e *Engine) logScriptEvent(req Request, decision, ruleID, hash, scriptPath, reason string, exitCode int) error {
	opts := &audit.LogOptions{
		PolicyLevel:   0,
		PolicyResult:  decision,
		PolicyRuleID:  ruleID,
		Justification: req.Justification,
		SafetyArg:     req.SafetyArg,
		ScriptHash:    hash,
		ScriptPath:    scriptPath,
	}
	_, err := e.logAudit(req.command(), nil, nil, exitCode, reason, 0, req.Cwd, req.Retry, opts)
	return err
}

// start is the only place the engine starts a process.
func (e *Engine) start(cmd *exec.Cmd) error {
	if e.runCommandFn != nil {
		return e.runCommandFn(cmd)
	}
	// A test that forgot its fake must not reach the machine it runs
	// on: a broken deny check would run what it was asked to refuse.
	if testing.Testing() {
		panic(fmt.Sprintf("doit: a test reached the real executor with %q; set Options.RunCommand (internal/testexec)", cmd.Args))
	}
	return cmd.Run()
}

// Execute evaluates policy and, if allowed, runs the command via sh -c.
// Shell composition (pipes, redirects, &&, ||) is handled by the shell;
// doit passes the command string through unchanged.
func (e *Engine) Execute(ctx context.Context, req Request) *Result {
	if res, handled := e.handleScriptGate(ctx, req, nil, nil); handled {
		return res
	}

	var stdout, stderr bytes.Buffer
	res := e.execute(ctx, req, &stdout, &stderr)
	res.Stdout = stdout.String()
	res.Stderr += stderr.String()
	return res
}

// ExecuteStreaming is like Execute but writes stdout/stderr to the provided
// writers instead of buffering. Returns the result (Stdout/Stderr will be empty).
func (e *Engine) ExecuteStreaming(ctx context.Context, req Request, stdout, stderr io.Writer) *Result {
	if res, handled := e.handleScriptGate(ctx, req, stdout, stderr); handled {
		res.Stdout = ""
		res.Stderr = ""
		return res
	}

	res := e.execute(ctx, req, stdout, stderr)
	if res.Stderr != "" && stderr != nil {
		fmt.Fprintln(stderr, res.Stderr)
	}
	res.Stderr = ""
	return res
}

func (e *Engine) execute(ctx context.Context, req Request, stdout, stderr io.Writer) *Result {
	args := req.args()
	pResult, segments, tiers, l3ev := e.evaluatePolicy(ctx, args, req, true)
	if pResult == nil {
		pResult = &policy.Result{Decision: policy.Escalate, Reason: "no policy decision"}
	}

	res := &Result{
		PolicyLevel:    pResult.Level,
		PolicyDecision: pResult.Decision.String(),
		PolicyReason:   pResult.Reason,
		PolicyRuleID:   pResult.RuleID,
	}
	if l3ev != nil {
		defer func() { go e.tryPromote() }()
	}
	if pResult.Decision != policy.Allow {
		res.ExitCode = 1
		res.Stderr = fmt.Sprintf("doit: policy: %s", pResult.Reason)
		var auditErr error
		res.AuditSeq, auditErr = e.logPolicyResult(req, pResult, segments, tiers, res.ExitCode, l3ev)
		if auditErr != nil {
			res.AuditError = auditErr.Error()
			res.Stderr += "\ndoit: " + auditErr.Error()
		}
		return res
	}

	// Nothing runs unless its record can be written.
	if err := e.auditReady(); err != nil {
		res.ExitCode = 1
		res.AuditError = err.Error()
		res.Stderr = "doit: not run: " + err.Error()
		return res
	}

	ctx = policy.NewEvalContext(ctx, &policy.EvalInfo{
		Level:         pResult.Level,
		Decision:      res.PolicyDecision,
		RuleID:        pResult.RuleID,
		Justification: req.Justification,
		SafetyArg:     req.SafetyArg,
		L3Evidence:    l3ev,
	})
	res.ExitCode, res.AuditSeq, res.AuditError = e.runCommand(ctx, args, req, stdout, stderr)
	return res
}

// PolicyStatus returns a summary of the policy engine state.
func (e *Engine) PolicyStatus() map[string]any {
	status := map[string]any{
		"l1_enabled": e.cfg.Policy.Level1Enabled,
		"l2_enabled": e.cfg.Policy.Level2Enabled,
		"l3_enabled": e.cfg.Policy.Level3Enabled,
	}

	e.l1Mu.RLock()
	if e.policyL1 != nil {
		status["l1_rules"] = len(e.policyL1.Rules())
		if sc := e.policyL1.StarlarkRuleCount(); sc > 0 {
			status["l1_starlark_rules"] = sc
		}
	}
	e.l1Mu.RUnlock()

	e.l2Mu.RLock()
	if e.policyL2 != nil {
		status["l2_loaded"] = true
		status["l2_entries"] = e.policyL2.EntryCount()
	}
	e.l2Mu.RUnlock()

	// Count overdue L2 reviews from the store on disk.
	if entries, err := policy.LoadStore(e.storePath); err == nil {
		overdue := 0
		for _, ent := range entries {
			if ent.Approved && !ent.Review.NextReview.IsZero() && policy.NeedsReview(ent.Review.NextReview) {
				overdue++
			}
		}
		if overdue > 0 {
			status["l2_overdue_reviews"] = overdue
		}
	}

	if e.policyL3 != nil {
		status["l3_model"] = e.cfg.Policy.Level3Model
	}

	if ws := e.ActiveSession(); ws != nil {
		status["session"] = map[string]any{
			"id":          ws.ID,
			"scope":       ws.Scope,
			"description": ws.Description,
			"started_at":  ws.StartedAt.Format(time.RFC3339),
			"remaining":   (ws.Timeout - time.Since(ws.StartedAt)).Truncate(time.Second).String(),
		}
	}

	return status
}

// CapabilityInfo describes a registered capability.
type CapabilityInfo struct {
	Name        string
	Tier        string
	Description string
}

// ListCapabilities returns all registered capabilities.
func (e *Engine) ListCapabilities() []CapabilityInfo {
	caps := e.reg.All()
	result := make([]CapabilityInfo, len(caps))
	for i, c := range caps {
		result[i] = CapabilityInfo{
			Name:        c.Name(),
			Tier:        c.Tier().String(),
			Description: c.Description(),
		}
	}
	return result
}

// RotateAuditLog archives the audit log beside itself and starts a new
// file chained to the archive. It returns the archive path, or "" when
// there was nothing to rotate.
func (e *Engine) RotateAuditLog() (string, error) {
	return e.logger.Rotate()
}

// AuditPath returns the configured audit log path.
func (e *Engine) AuditPath() string {
	return e.cfg.Audit.Path
}

// Config returns the merged configuration the engine is operating under.
// The threat-model-driven check_config consumer needs to inspect tier and
// L3 model settings; exposing the whole config keeps the engine the single
// source of truth without forcing callers to re-load YAML.
func (e *Engine) Config() *config.Config {
	return e.cfg
}

// StorePath returns the L2 policy store path.
func (e *Engine) StorePath() string {
	return e.storePath
}

// StarlarkRulesDir returns the configured Starlark rules directory.
func (e *Engine) StarlarkRulesDir() string {
	return e.cfg.Policy.StarlarkRulesDir
}

// ScriptApprovalStorePath returns the file path backing the
// script-content-hash approval store.
func (e *Engine) ScriptApprovalStorePath() string {
	return e.scriptStore.Path()
}

// DurationStorePath returns the file path backing the learned
// per-pattern duration statistics.
func (e *Engine) DurationStorePath() string {
	return e.durationStore.Path()
}

// LearnDurations refreshes the learned-duration store from the audit
// log synchronously. Returns the number of patterns recorded. Useful
// for tests and admin triggers; background refresh also fires
// automatically alongside auto-promotion.
func (e *Engine) LearnDurations() (int, error) {
	entries, err := audit.Tail(e.logger.Path(), durationLearnWindow)
	if err != nil {
		return 0, err
	}
	stats := policy.AggregateDurations(entries)
	if len(stats) == 0 {
		return 0, nil
	}
	if err := e.durationStore.Replace(stats); err != nil {
		return 0, err
	}
	return len(stats), nil
}

// ApproveScript records a user approval for a script content hash. The
// pathHint is stored for display/audit context only — identity is by
// hash alone. Writes an audit entry marking the approval.
func (e *Engine) ApproveScript(hash, pathHint, justification string) (*script.Approval, error) {
	if hash == "" {
		return nil, fmt.Errorf("hash is required")
	}
	// Record the approval before it takes effect: an approval that cannot
	// be audited is not granted.
	opts := &audit.LogOptions{
		PolicyLevel:   0,
		PolicyResult:  "allow",
		PolicyRuleID:  "script-hash-approved",
		Justification: justification,
		ScriptHash:    hash,
		ScriptPath:    pathHint,
	}
	if _, err := e.logAudit("<script-approval>", []string{"script"}, []string{"script"}, 0, "", 0, "", false, opts); err != nil {
		return nil, fmt.Errorf("approval not recorded: %w", err)
	}
	return e.scriptStore.Approve(hash, pathHint, justification)
}

// RevokeScriptApproval removes an approval for the given content hash.
// Returns an error if no such approval exists, or if the revocation took
// effect but could not be audited.
func (e *Engine) RevokeScriptApproval(hash string) error {
	if err := e.scriptStore.Revoke(hash); err != nil {
		return err
	}
	opts := &audit.LogOptions{
		PolicyLevel:  0,
		PolicyResult: "deny",
		PolicyRuleID: "script-hash-revoked",
		ScriptHash:   hash,
	}
	if _, err := e.logAudit("<script-revocation>", []string{"script"}, []string{"script"}, 0, "", 0, "", false, opts); err != nil {
		return fmt.Errorf("approval revoked, but %w", err)
	}
	return nil
}

// ListScriptApprovals returns all recorded script approvals.
func (e *Engine) ListScriptApprovals() ([]script.Approval, error) {
	return e.scriptStore.List()
}

// OverdueReviews returns L2 policy entries that are due for review.
func (e *Engine) OverdueReviews() ([]policy.PolicyEntry, error) {
	entries, err := policy.LoadStore(e.storePath)
	if err != nil {
		return nil, err
	}
	var overdue []policy.PolicyEntry
	for _, ent := range entries {
		if ent.Approved && !ent.Review.NextReview.IsZero() && policy.NeedsReview(ent.Review.NextReview) {
			overdue = append(overdue, ent)
		}
	}
	return overdue, nil
}

// SelfAudit runs a self-audit of the policy rules and returns findings.
func (e *Engine) SelfAudit() ([]policy.AuditFinding, error) {
	entries, err := policy.LoadStore(e.storePath)
	if err != nil {
		return nil, fmt.Errorf("load store: %w", err)
	}

	// Collect L1 rule IDs as hint strings.
	var l1Rules []string
	e.l1Mu.RLock()
	if e.policyL1 != nil {
		for _, r := range e.policyL1.Rules() {
			l1Rules = append(l1Rules, r.ID)
		}
	}
	e.l1Mu.RUnlock()

	// Collect Starlark rule IDs from the rules directory.
	var starlarkRules []string
	if dir := e.cfg.Policy.StarlarkRulesDir; dir != "" {
		if starRules, err := doitstar.LoadDir(dir); err == nil {
			for _, r := range starRules {
				starlarkRules = append(starlarkRules, r.ID)
			}
		}
	}

	return policy.AuditRules(l1Rules, entries, starlarkRules), nil
}

// ProjectContext returns the discovered project context, or nil if no project
// root was set or discovery has not been run.
func (e *Engine) ProjectContext() *doitctx.ProjectContext {
	return e.projectCtx
}

// ReadRepoFile reads an allowlisted file from the engine's project root.
// A caller-provided root is an assertion about the configured root.
func (e *Engine) ReadRepoFile(root, filename string) ([]byte, error) {
	if e.repoRoot == nil {
		return nil, errors.New("engine project root is not configured")
	}
	if root != "" {
		resolved, err := doitctx.ResolveProjectRoot(root)
		if err != nil {
			return nil, err
		}
		if resolved != e.projectRoot {
			return nil, errors.New("project_root does not match the engine project root")
		}
	}
	return doitctx.ReadRootFile(e.repoRoot, filename)
}

// LogElicitationEntry writes an elicitation audit entry (Phase 1 or Phase 2)
// to the audit chain. Returns the assigned sequence number. The parentSeq
// field in opts should be set to the AuditSeq of the originating command entry
// so postmortem can reconstruct the elicitation → promotion → future-decisions
// chain.
func (e *Engine) LogElicitationEntry(opts *audit.LogOptions) (uint64, error) {
	pipeline := "<elicitation>"
	if opts.ProposedRuleSource != "" {
		pipeline = "<elicitation-promotion>"
	}
	return e.logAudit(pipeline, nil, nil, 0, "", 0, "", false, opts)
}

// ErrNotRememberable is returned by RecordDecision for an allow it
// cannot store exactly. A learned allow covers exactly the approved
// command, and the learned-policy file can name exactly only a single
// plain command of one or two literal words.
var ErrNotRememberable = errors.New("allow always can only be remembered for a single command of one or two plain words (no operators, redirections, quoting that changes them, variables or globs); this command was allowed once")

// RecordDecision adds a learned policy entry (L2) for a command and
// reloads the L2 engine. An allow covers exactly that command; if it
// cannot be stored exactly, nothing is recorded and the error wraps
// ErrNotRememberable. A deny covers every command whose words could
// begin with the command's first two words.
func (e *Engine) RecordDecision(command, decision string) error {
	if e.storePath == "" {
		return fmt.Errorf("no policy store configured")
	}

	var match policy.MatchCriteria
	if decision == "allow" {
		m, ok := policy.ExactCriteria(command)
		if !ok {
			return fmt.Errorf("%q: %w", command, ErrNotRememberable)
		}
		match = m
	} else {
		m, ok := policy.PatternCriteria(command)
		if !ok {
			return fmt.Errorf("%q: cannot remember a %s for a command whose name is not known before it runs", command, decision)
		}
		match = m
	}
	cap := match.Cap

	now := time.Now().UTC()
	entry := policy.PolicyEntry{
		ID:          fmt.Sprintf("user-%s-%s", cap, rand.Text()),
		Description: fmt.Sprintf("User %s for %s", decision, command),
		Match:       match,
		Decision:    decision,
		Reasoning:   "User decision via MCP elicitation",
		Confidence:  "high",
		Provenance:  "human",
		Approved:    true,
		Review: policy.ReviewSchedule{
			Created:    now,
			NextReview: now.Add(7 * 24 * time.Hour),
		},
	}

	added, err := policy.AppendEntries(e.storePath, []policy.PolicyEntry{entry})
	if err != nil {
		return fmt.Errorf("append policy entry: %w", err)
	}
	if added > 0 {
		return e.reloadL2()
	}
	return nil
}

// DeletePolicyEntry removes an entry and refreshes the live L2 snapshot.
func (e *Engine) DeletePolicyEntry(id string) error {
	if err := policy.DeleteEntry(e.storePath, id); err != nil {
		return err
	}
	return e.reloadL2()
}

// RuleProposal describes a proposed Starlark rule at a specific generality.
type RuleProposal struct {
	Description string // human-readable description of what this rule covers
	Generality  string // "broad", "moderate", "narrow"
	Source      string // generated Starlark source code
}

// parsedCommand holds the semantic decomposition of a command string.
type parsedCommand struct {
	Cap        string   // capability name (first token)
	Subcmd     string   // subcommand (first non-flag after cap)
	Flags      []string // all flag tokens (normalised)
	Paths      []string // positional args that look like filesystem paths
	Positional []string // all non-flag positional arguments after subcmd
}

// parseCommand decomposes a command string into semantic components.
// It handles combined short flags (-rf → -r, -f), flag=value syntax
// (--output=json → --output), and recognises common subcommand patterns.
func parseCommand(command string) parsedCommand {
	parts := strings.Fields(command)
	if len(parts) == 0 {
		return parsedCommand{}
	}

	pc := parsedCommand{Cap: parts[0]}

	// Detect subcommand: first non-flag token after the capability.
	rest := parts[1:]
	if len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		pc.Subcmd = rest[0]
		rest = rest[1:]
	}

	for _, arg := range rest {
		if arg == "--" {
			continue
		}
		if strings.HasPrefix(arg, "--") {
			// Long flag: split --flag=value into just the flag.
			if eqIdx := strings.Index(arg, "="); eqIdx >= 0 {
				pc.Flags = append(pc.Flags, arg[:eqIdx])
			} else {
				pc.Flags = append(pc.Flags, arg)
			}
		} else if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			// Short flag(s): expand combined flags (-rf → -r, -f).
			// Stop expansion if we hit a digit (e.g. -j4 → -j).
			for i, ch := range arg[1:] {
				if ch >= '0' && ch <= '9' {
					// Numeric value attached to previous flag; keep the flag prefix.
					if i == 0 {
						pc.Flags = append(pc.Flags, "-"+string(arg[1]))
					}
					break
				}
				pc.Flags = append(pc.Flags, "-"+string(ch))
			}
		} else {
			// Positional argument.
			pc.Positional = append(pc.Positional, arg)
			if looksLikePath(arg) {
				pc.Paths = append(pc.Paths, arg)
			}
		}
	}
	return pc
}

// looksLikePath returns true if arg looks like a filesystem path.
func looksLikePath(arg string) bool {
	return strings.HasPrefix(arg, "/") ||
		strings.HasPrefix(arg, "./") ||
		strings.HasPrefix(arg, "../") ||
		strings.Contains(arg, "/")
}

// ProposeRules generates Starlark rule proposals at varying generality levels
// for a given command decision. Returns 2-3 options for the user to choose from.
//
// The parser handles edge cases that simple string splitting misses:
//   - Combined short flags (-rf → -r, -f)
//   - Long flag=value syntax (--output=json → --output flag)
//   - Numeric flag values (-j4 → -j flag)
//   - Path-like positional arguments
func (e *Engine) ProposeRules(command string, decision string) []RuleProposal {
	pc := parseCommand(command)
	if pc.Cap == "" {
		return nil
	}

	var proposals []RuleProposal
	decWord := "deny"
	if decision == "allow" {
		decWord = "allow"
	}
	bypassable := decision != "deny"

	// Narrow: exact command pattern (cap + subcmd + specific flags).
	if pc.Subcmd != "" && len(pc.Flags) > 0 {
		ruleID := fmt.Sprintf("%s-%s-%s-flags", decWord, pc.Cap, pc.Subcmd)
		flagLabel := strings.Join(pc.Flags, ", ")

		// Build comprehensive test cases.
		testCases := []doitstar.GenerateTestCase{
			// Exact command that triggered the rule.
			{Command: pc.Cap, Args: append([]string{pc.Subcmd}, pc.Flags...), Expect: decWord},
			// Same subcommand without the flags → should not match.
			{Command: pc.Cap, Args: []string{pc.Subcmd}, Expect: "escalate"},
			// Different subcommand with same flags → should not match.
			{Command: pc.Cap, Args: append([]string{"other"}, pc.Flags...), Expect: "escalate"},
		}
		// Edge case: combined short flags if any short flags are present.
		var shortChars []byte
		for _, f := range pc.Flags {
			if len(f) == 2 && f[0] == '-' && f[1] != '-' {
				shortChars = append(shortChars, f[1])
			}
		}
		if len(shortChars) >= 2 {
			combined := "-" + string(shortChars)
			testCases = append(testCases, doitstar.GenerateTestCase{
				Command: pc.Cap, Args: []string{pc.Subcmd, combined}, Expect: decWord,
			})
		}

		source := doitstar.Generate(doitstar.GenerateRequest{
			RuleID:      ruleID,
			Description: fmt.Sprintf("%s %s %s with %s", upperFirst(decWord), pc.Cap, pc.Subcmd, flagLabel),
			Bypassable:  bypassable,
			Command:     pc.Cap,
			Subcommand:  pc.Subcmd,
			RejectFlags: pc.Flags,
			Decision:    decWord,
			TestCases:   testCases,
		})
		proposals = append(proposals, RuleProposal{
			Description: fmt.Sprintf("%s `%s %s` with %s (narrow)", upperFirst(decWord), pc.Cap, pc.Subcmd, flagLabel),
			Generality:  "narrow",
			Source:      source,
		})
	}

	// Narrow (path-based): cap + subcmd + specific path arguments.
	if pc.Subcmd != "" && len(pc.Paths) > 0 && len(pc.Flags) == 0 {
		ruleID := fmt.Sprintf("%s-%s-%s-paths", decWord, pc.Cap, pc.Subcmd)
		source := doitstar.Generate(doitstar.GenerateRequest{
			RuleID:      ruleID,
			Description: fmt.Sprintf("%s %s %s targeting %s", upperFirst(decWord), pc.Cap, pc.Subcmd, strings.Join(pc.Paths, ", ")),
			Bypassable:  bypassable,
			Command:     pc.Cap,
			Subcommand:  pc.Subcmd,
			RejectPaths: pc.Paths,
			Decision:    decWord,
			TestCases: []doitstar.GenerateTestCase{
				{Command: pc.Cap, Args: append([]string{pc.Subcmd}, pc.Paths...), Expect: decWord},
				{Command: pc.Cap, Args: []string{pc.Subcmd, "safe-path"}, Expect: "escalate"},
				{Command: pc.Cap, Args: []string{pc.Subcmd}, Expect: "escalate"},
			},
		})
		proposals = append(proposals, RuleProposal{
			Description: fmt.Sprintf("%s `%s %s` targeting %s (narrow)", upperFirst(decWord), pc.Cap, pc.Subcmd, strings.Join(pc.Paths, ", ")),
			Generality:  "narrow",
			Source:      source,
		})
	}

	// Narrow (no subcmd, flags only): cap + specific flags.
	if pc.Subcmd == "" && len(pc.Flags) > 0 {
		ruleID := fmt.Sprintf("%s-%s-flags", decWord, pc.Cap)
		flagLabel := strings.Join(pc.Flags, ", ")

		testCases := []doitstar.GenerateTestCase{
			{Command: pc.Cap, Args: pc.Flags, Expect: decWord},
			{Command: pc.Cap, Args: []string{"safe-arg"}, Expect: "escalate"},
		}

		source := doitstar.Generate(doitstar.GenerateRequest{
			RuleID:      ruleID,
			Description: fmt.Sprintf("%s %s with %s", upperFirst(decWord), pc.Cap, flagLabel),
			Bypassable:  bypassable,
			Command:     pc.Cap,
			RejectFlags: pc.Flags,
			Decision:    decWord,
			TestCases:   testCases,
		})
		proposals = append(proposals, RuleProposal{
			Description: fmt.Sprintf("%s `%s` with %s (narrow)", upperFirst(decWord), pc.Cap, flagLabel),
			Generality:  "narrow",
			Source:      source,
		})
	}

	// Narrow (no subcmd, paths only): cap + path arguments.
	if pc.Subcmd == "" && len(pc.Paths) > 0 && len(pc.Flags) == 0 {
		ruleID := fmt.Sprintf("%s-%s-paths", decWord, pc.Cap)
		source := doitstar.Generate(doitstar.GenerateRequest{
			RuleID:      ruleID,
			Description: fmt.Sprintf("%s %s targeting %s", upperFirst(decWord), pc.Cap, strings.Join(pc.Paths, ", ")),
			Bypassable:  bypassable,
			Command:     pc.Cap,
			RejectPaths: pc.Paths,
			Decision:    decWord,
			TestCases: []doitstar.GenerateTestCase{
				{Command: pc.Cap, Args: pc.Paths, Expect: decWord},
				{Command: pc.Cap, Args: []string{"safe-path"}, Expect: "escalate"},
			},
		})
		proposals = append(proposals, RuleProposal{
			Description: fmt.Sprintf("%s `%s` targeting %s (narrow)", upperFirst(decWord), pc.Cap, strings.Join(pc.Paths, ", ")),
			Generality:  "narrow",
			Source:      source,
		})
	}

	// Moderate: cap + subcmd (any flags).
	if pc.Subcmd != "" {
		ruleID := fmt.Sprintf("%s-%s-%s", decWord, pc.Cap, pc.Subcmd)
		source := doitstar.Generate(doitstar.GenerateRequest{
			RuleID:      ruleID,
			Description: fmt.Sprintf("%s %s %s (any flags)", upperFirst(decWord), pc.Cap, pc.Subcmd),
			Bypassable:  bypassable,
			Command:     pc.Cap,
			Subcommand:  pc.Subcmd,
			Decision:    decWord,
			TestCases: []doitstar.GenerateTestCase{
				{Command: pc.Cap, Args: []string{pc.Subcmd}, Expect: decWord},
				{Command: pc.Cap, Args: []string{pc.Subcmd, "--some-flag"}, Expect: decWord},
				{Command: pc.Cap, Args: []string{"other"}, Expect: "escalate"},
			},
		})
		proposals = append(proposals, RuleProposal{
			Description: fmt.Sprintf("%s `%s %s` (any flags) (moderate)", upperFirst(decWord), pc.Cap, pc.Subcmd),
			Generality:  "moderate",
			Source:      source,
		})
	}

	// Broad: cap only (any subcommand, any flags).
	{
		ruleID := fmt.Sprintf("%s-%s", decWord, pc.Cap)
		testCases := []doitstar.GenerateTestCase{
			{Command: pc.Cap, Args: nil, Expect: decWord},
		}
		// Include a different command that should not match.
		otherCap := "other"
		if pc.Cap == "other" {
			otherCap = "different"
		}
		testCases = append(testCases, doitstar.GenerateTestCase{
			Command: otherCap, Args: nil, Expect: "escalate",
		})

		source := doitstar.Generate(doitstar.GenerateRequest{
			RuleID:      ruleID,
			Description: fmt.Sprintf("%s all %s commands", upperFirst(decWord), pc.Cap),
			Bypassable:  bypassable,
			Command:     pc.Cap,
			Decision:    decWord,
			TestCases:   testCases,
		})
		proposals = append(proposals, RuleProposal{
			Description: fmt.Sprintf("%s all `%s` commands (broad)", upperFirst(decWord), pc.Cap),
			Generality:  "broad",
			Source:      source,
		})
	}

	return proposals
}

// WriteStarlarkRule writes a Starlark rule to the rules directory.
func (e *Engine) WriteStarlarkRule(ruleID, source string) error {
	dir := e.cfg.Policy.StarlarkRulesDir
	if dir == "" {
		return fmt.Errorf("no starlark_rules_dir configured")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create rules dir: %w", err)
	}
	path := filepath.Join(dir, ruleID+".star")
	return os.WriteFile(path, []byte(source), 0o644)
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// IssueHumanApproval is for trusted hosts after a human approves execution.
// The host must obtain the decision through a channel the agent cannot answer
// on the user's behalf.
func (e *Engine) IssueHumanApproval(req Request) (string, error) {
	if e.tokenStore == nil {
		return "", errors.New("approval tokens not enabled")
	}
	scope, err := req.approvalScope()
	if err != nil {
		return "", err
	}
	return e.tokenStore.IssueHumanApproval(scope)
}

// ValidateApproval checks an approval token for an args-based request
// without consuming it.
func (e *Engine) ValidateApproval(token string, args []string) error {
	return e.ValidateCommandApproval(token, strings.Join(args, " "))
}

// ValidateCommandApproval checks an approval token for the exact shell command
// without consuming it. Execute also checks the execution scope.
func (e *Engine) ValidateCommandApproval(token, command string) error {
	if e.tokenStore == nil {
		return errors.New("approval tokens not enabled")
	}
	return e.tokenStore.PeekCommand(token, command)
}

// --- internal ---

// command is the exact string that policy evaluates and the shell runs.
// Args, when set, take precedence over Command for both, so a caller
// cannot have one command evaluated and a different one executed.
func (req Request) command() string {
	if len(req.Args) > 0 {
		return strings.Join(req.Args, " ")
	}
	return req.Command
}

func (req *Request) args() []string {
	if len(req.Args) > 0 {
		return req.Args
	}
	if req.Command != "" {
		return strings.Fields(req.Command)
	}
	return nil
}

func (req Request) approvalScope() (policy.TokenScope, error) {
	command := req.command()
	if strings.TrimSpace(command) == "" {
		return policy.TokenScope{}, errors.New("empty approval command")
	}
	cwd, err := filepath.Abs(req.Cwd)
	if err != nil {
		return policy.TokenScope{}, fmt.Errorf("resolve approval working directory: %w", err)
	}
	return policy.TokenScope{Command: command, Cwd: cwd, Env: req.Env, TimeoutSeconds: req.TimeoutSeconds}, nil
}

func (e *Engine) evaluatePolicy(ctx context.Context, args []string, req Request, consumeApproval bool) (result *policy.Result, segments, tiers []string, l3ev *policy.CascadeEvidence) {
	if len(args) == 0 {
		return nil, nil, nil, nil
	}

	// Token validation first.
	if req.Approved != "" {
		scope, err := req.approvalScope()
		if err == nil {
			if e.tokenStore == nil {
				err = errors.New("approval tokens not enabled")
			} else if consumeApproval {
				_, err = e.tokenStore.Validate(req.Approved, scope)
			} else {
				err = e.tokenStore.Peek(req.Approved, scope)
			}
		}
		if err != nil {
			return &policy.Result{
				Decision: policy.Deny,
				Level:    3,
				Reason:   fmt.Sprintf("invalid approval token: %v", err),
				RuleID:   "approval-token",
			}, nil, nil, nil
		}
		// A human approval replaces escalation and bypassable rules, as
		// --retry does, but never a permanent L1 deny. The elicitation
		// prompt is not offered for those, so no human was asked.
		e.l1Mu.RLock()
		l1 := e.policyL1
		e.l1Mu.RUnlock()
		if l1 != nil {
			permanent := l1.Evaluate(&policy.Request{Command: req.command(), Cwd: req.Cwd, Retry: true})
			if permanent.Decision == policy.Deny && !permanent.Bypassable {
				return permanent, nil, nil, nil
			}
		}
		return &policy.Result{
			Decision: policy.Allow,
			Level:    3,
			Reason:   "approved via approval token",
			RuleID:   "approval-token",
		}, nil, nil, nil
	}

	// Extract the first word as the capability name for tier lookup.
	// This is used only for audit log coarse-filtering (segments/tiers fields).
	// The shell handles all composition (&&, |, ;, etc.) — the full command
	// string is passed to policy layers as an opaque string.
	capName := args[0]
	tier := cap.TierRead
	if c, lookupErr := e.reg.Lookup(capName); lookupErr == nil {
		tier = c.Tier()
	}
	segments = append(segments, capName)
	tiers = append(tiers, tier.String())

	policyReq := &policy.Request{
		Command:                 req.command(),
		Cwd:                     req.Cwd,
		Retry:                   req.Retry,
		Justification:           req.Justification,
		SafetyArg:               req.SafetyArg,
		TimeoutSeconds:          req.TimeoutSeconds,
		ExpectedDurationSeconds: req.ExpectedDurationSeconds,
	}
	if e.projectCtx != nil {
		policyReq.ProjectType = string(e.projectCtx.Type)
	}

	// L1: deterministic rules.
	e.l1Mu.RLock()
	l1 := e.policyL1
	e.l1Mu.RUnlock()
	if l1 != nil {
		result = l1.Evaluate(policyReq)
	} else {
		result = &policy.Result{Decision: policy.Escalate, Level: 1, Reason: "L1 disabled"}
	}

	// L2 snapshots are immutable once published.
	e.l2Mu.RLock()
	l2 := e.policyL2
	e.l2Mu.RUnlock()
	if result.Decision == policy.Escalate && l2 != nil {
		result = l2.Evaluate(policyReq)
	}

	// Duration anomaly sanity check (L2-scope) — fires when the request
	// carries a time expectation that deviates sharply from learned
	// history for this cap+subcmd+project. Skipped under --retry (mirrors
	// L2's own --retry bypass). Runs only when the command would otherwise
	// be allowed or escalated (never overrides a hard deny).
	if !policyReq.Retry && result.Decision != policy.Deny && e.durationStore != nil && (policyReq.ExpectedDurationSeconds > 0 || policyReq.TimeoutSeconds > 0) {
		if stats, err := e.durationStore.LookupForCommand(policyReq.Command, e.projectRoot); err == nil && stats != nil {
			if anomaly := policy.CheckDurationAnomaly(policyReq, stats); anomaly != nil {
				result = anomaly
			}
		}
	}

	// L3: LLM evaluation via `claude -p`. Synchronous — L3 is always
	// available the moment the engine finishes construction, so
	// there is no readiness check here.
	if result.Decision == policy.Escalate && e.policyL3 != nil {
		log.Printf("doit: L3 LLM call starting for %q", policyReq.Command)
		t0 := time.Now()

		maxChars := e.cfg.Audit.L3MaxChars

		ws := e.ActiveSession()
		if ws != nil {
			sessionCtx := &policy.SessionContext{
				Scope:       ws.Scope,
				Description: ws.Description,
			}
			result, l3ev = e.policyL3.EvaluateWithEvidence(ctx, policyReq, sessionCtx, maxChars)
		} else {
			result, l3ev = e.policyL3.EvaluateWithEvidence(ctx, policyReq, nil, maxChars)
		}

		elapsed := time.Since(t0)
		log.Printf("doit: L3 LLM call completed in %v: %s (%s)", elapsed, result.Decision, result.Reason)
	}
	return result, segments, tiers, l3ev
}

func (e *Engine) runCommand(ctx context.Context, args []string, req Request, stdout, stderr io.Writer) (int, uint64, string) {
	return e.runShellCommand(ctx, args, req, stdout, stderr)
}

// runShellCommand executes req.command() via sh -c, propagating exit codes.
// Honours req.TimeoutSeconds: when > 0, the process is killed on expiry
// via context cancellation. The third result reports a record that could
// not be written.
func (e *Engine) runShellCommand(ctx context.Context, args []string, req Request, stdout, stderr io.Writer) (int, uint64, string) {
	cmdStr := req.command()

	ctx, cancel := withTimeoutIfSet(ctx, req.TimeoutSeconds)
	defer cancel()

	// Determine capture config.
	capSize := e.cfg.Audit.OutputExcerptBytes
	if capSize <= 0 {
		capSize = 4096
	}
	captureMode := e.cfg.Audit.CaptureOutput
	if captureMode == "" {
		captureMode = "on_failure"
	}

	// Check whether the capability has redact_output set.
	redact := false
	if len(args) > 0 {
		if c, err := e.reg.Lookup(args[0]); err == nil {
			redact = c.RedactOutput()
		}
	}

	// Set up tee writers. We always capture when mode != "never" (or redact),
	// and decide at audit time whether to attach. This avoids two command runs.
	var capOut, capErr *captureWriter
	outW := stdout
	errW := stderr
	if captureMode != "never" {
		capOut = &captureWriter{cap: capSize}
		capErr = &captureWriter{cap: capSize}
		if stdout != nil {
			outW = io.MultiWriter(stdout, capOut)
		} else {
			outW = capOut
		}
		if stderr != nil {
			errW = io.MultiWriter(stderr, capErr)
		} else {
			errW = capErr
		}
	}

	cmd := exec.CommandContext(ctx, "sh", "-c", cmdStr)
	configureProcessGroup(cmd)
	cmd.Stdout = outW
	cmd.Stderr = errW
	if req.Cwd != "" {
		cmd.Dir = req.Cwd
	}
	if req.Env != nil {
		cmd.Env = os.Environ()
		for k, v := range req.Env {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}

	start := time.Now()
	err := e.start(cmd)
	duration := time.Since(start)

	exitCode := 0
	errMsg := ""
	timedOut := false
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			timedOut = true
			exitCode = timeoutExitCode
			errMsg = fmt.Sprintf("timed out after %ds", req.TimeoutSeconds)
			fmt.Fprintf(errW, "doit: command timed out after %ds\n", req.TimeoutSeconds)
		} else {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				exitCode = exitErr.ExitCode()
			} else {
				exitCode = 2
				errMsg = err.Error()
				fmt.Fprintf(errW, "doit: %v\n", err)
			}
		}
	}

	var stdoutExcerpt, stderrExcerpt string
	if capOut != nil {
		failure := exitCode != 0 || timedOut
		if shouldCapture(captureMode, failure) {
			if redact {
				stdoutExcerpt = redactedMarker
				stderrExcerpt = redactedMarker
			} else {
				stdoutExcerpt = capOut.excerpt()
				stderrExcerpt = capErr.excerpt()
			}
		}
	}

	seq, auditErr := e.logExecutionWithExcerpts(ctx, cmdStr, nil, nil, exitCode, errMsg, duration, req, timedOut, stdoutExcerpt, stderrExcerpt)
	if auditErr != nil {
		msg := ranUnrecorded(exitCode, auditErr)
		if stderr != nil {
			fmt.Fprintf(stderr, "doit: %s\n", msg)
		}
		return exitCode, seq, msg
	}
	return exitCode, seq, ""
}

// ranUnrecorded describes a command that ran but whose record could not be
// written: the log broke while it ran (auditReady checked it before). The
// exit code stays the command's own, so a caller does not mistake a
// command that succeeded for one that failed and run it again.
func ranUnrecorded(exitCode int, err error) string {
	return fmt.Sprintf("the command ran (exit %d) but its audit record was not written: %v", exitCode, err)
}

// auditReady checks, before an operation that must not happen unaudited,
// that the audit log can be extended.
func (e *Engine) auditReady() error {
	if err := e.logger.Check(); err != nil {
		err = fmt.Errorf("audit log %s: %w", e.logger.Path(), err)
		fmt.Fprintf(os.Stderr, "doit: %v\n", err)
		return err
	}
	return nil
}

// timeoutExitCode is returned when doit kills a process after its
// timeout expires — 128 + SIGKILL(9) by POSIX convention.
const timeoutExitCode = 137

// withTimeoutIfSet returns a derived context with the given timeout
// applied when seconds > 0; otherwise returns the context unchanged
// with a no-op cancel.
func withTimeoutIfSet(ctx context.Context, seconds int) (context.Context, context.CancelFunc) {
	if seconds <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, time.Duration(seconds)*time.Second)
}

func (e *Engine) logExecutionWithExcerpts(ctx context.Context, cmdStr string, segments, tiers []string, exitCode int, errMsg string, duration time.Duration, req Request, timedOut bool, stdoutExcerpt, stderrExcerpt string) (uint64, error) {
	opts := &audit.LogOptions{}
	if info := policy.EvalFromContext(ctx); info != nil {
		opts.PolicyLevel = info.Level
		opts.PolicyResult = info.Decision
		opts.PolicyRuleID = info.RuleID
		opts.Justification = info.Justification
		opts.SafetyArg = info.SafetyArg
		if info.L3Evidence != nil {
			opts.L3Fast = info.L3Evidence.Fast
			opts.L3Deep = info.L3Evidence.Deep
		}
	}
	if req.ExpectedDurationSeconds > 0 {
		opts.ExpectedDuration = float64(req.ExpectedDurationSeconds) * 1000.0
	}
	opts.TimedOut = timedOut
	opts.ProjectRoot = e.projectRoot
	opts.StdoutExcerpt = stdoutExcerpt
	opts.StderrExcerpt = stderrExcerpt
	return e.logAudit(cmdStr, segments, tiers, exitCode, errMsg, duration, req.Cwd, req.Retry, opts)
}

func (e *Engine) logPolicyResult(req Request, result *policy.Result, segments, tiers []string, exitCode int, l3ev *policy.CascadeEvidence) (uint64, error) {
	opts := &audit.LogOptions{
		PolicyLevel:   result.Level,
		PolicyResult:  result.Decision.String(),
		PolicyRuleID:  result.RuleID,
		Justification: req.Justification,
		SafetyArg:     req.SafetyArg,
	}
	if l3ev != nil {
		opts.L3Fast = l3ev.Fast
		opts.L3Deep = l3ev.Deep
	}
	return e.logAudit(req.command(), segments, tiers, exitCode, result.Reason, 0, req.Cwd, req.Retry, opts)
}

// logAudit appends an entry and returns the failure for the caller to
// report with its result. It is also printed on the server's stderr for
// the operator, since an agent may discard the result.
func (e *Engine) logAudit(command string, segments, tiers []string, exitCode int, message string, elapsed time.Duration, cwd string, retry bool, opts *audit.LogOptions) (uint64, error) {
	seq, err := e.logger.Log(command, segments, tiers, exitCode, message, elapsed, cwd, retry, opts)
	if err != nil {
		err = fmt.Errorf("audit log %s: %w", e.logger.Path(), err)
		fmt.Fprintf(os.Stderr, "doit: %v\n", err)
	}
	return seq, err
}

func (e *Engine) tryPromote() {
	if e.storePath == "" {
		return
	}
	select {
	case e.promoteCh <- struct{}{}:
		defer func() { <-e.promoteCh }()
	default:
		return
	}

	entries, err := audit.Query(e.logger.Path(), &audit.Filter{PolicyLevel: 3})
	if err != nil {
		log.Printf("doit: auto-promote: query audit log: %v", err)
		return
	}

	candidates := policy.AnalyseL3Decisions(entries, policy.PromoteOptions{})
	if len(candidates) == 0 {
		return
	}

	var newEntries []policy.PolicyEntry
	now := time.Now().UTC()
	for i := range candidates {
		newEntries = append(newEntries, policy.CandidateToEntry(&candidates[i], now))
	}

	added, err := policy.AppendEntries(e.storePath, newEntries)
	if err != nil {
		log.Printf("doit: auto-promote: append entries: %v", err)
		return
	}
	if added > 0 {
		log.Printf("doit: auto-promote: added %d new learned policy entries", added)
		if err := e.reloadL2(); err != nil {
			log.Printf("doit: auto-promote: %v", err)
		}
	}

	// Piggy-back duration learning on the same background firing.
	// Cheap enough (single audit tail + aggregate) to co-locate.
	e.tryLearnDurations()
}

// tryLearnDurations aggregates per-pattern duration statistics from the
// audit log and persists them to the duration store. Invoked on the
// same schedule as tryPromote (best-effort, fire-and-forget); failures
// are logged but do not surface to the caller.
func (e *Engine) tryLearnDurations() {
	if e.durationStore == nil {
		return
	}
	entries, err := audit.Tail(e.logger.Path(), durationLearnWindow)
	if err != nil {
		log.Printf("doit: learn-durations: tail audit log: %v", err)
		return
	}
	stats := policy.AggregateDurations(entries)
	if len(stats) == 0 {
		return
	}
	if err := e.durationStore.Replace(stats); err != nil {
		log.Printf("doit: learn-durations: save: %v", err)
	}
}

// durationLearnWindow bounds how many recent audit entries we rescan
// to rebuild the learned duration distributions. Large enough for
// meaningful percentile estimates, small enough to stay cheap.
const durationLearnWindow = 5000

func (e *Engine) reloadL2() error {
	e.l2Mu.Lock()
	defer e.l2Mu.Unlock()
	entries, err := policy.LoadStore(e.storePath)
	if err != nil {
		return fmt.Errorf("reload L2: %w", err)
	}
	e.policyL2 = policy.NewLevel2(entries)
	return nil
}
