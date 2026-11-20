# Stability

doit follows [semantic versioning](https://semver.org/). Once 1.0 ships,
breaking changes to the public API, MCP interface, configuration format,
audit log format, or Starlark rule contract will require a major version
bump. The pre-1.0 period exists to get these right.

Snapshot as of v0.9.0.

## Interaction surface catalogue

### MCP tools (primary interface)

**Core execution**

| Tool | Parameters | Stability |
|---|---|---|
| `doit_execute` | command, justification, safety_arg, cwd, approved, timeout_seconds, expected_duration_seconds | Stable |
| `doit_dry_run` | command, justification, safety_arg, cwd, timeout_seconds, expected_duration_seconds | Stable |
| `doit_approve` | token, command | Stable |

**Work sessions**

| Tool | Parameters | Stability |
|---|---|---|
| `doit_session_start` | scope (required), description, timeout_minutes | Needs review |
| `doit_session_end` | session_id (optional) | Needs review |
| `doit_session_status` | (none) | Needs review |

**Policy inspection and management**

| Tool | Parameters | Stability |
|---|---|---|
| `doit_policy_status` | (none) | Stable |
| `doit_policy_list` | (none) | Needs review |
| `doit_policy_delete` | id (required) | Needs review |
| `doit_policy_review` | (none) | Needs review |
| `doit_self_audit` | (none) | Needs review |
| `doit_list_capabilities` | tier (optional) | Stable |
| `doit_approvals_list` | (none) | Needs review |
| `doit_approvals_revoke` | hash (required) | Needs review |
| `doit_durations_list` | (none) | Needs review |

**Audit log**

| Tool | Parameters | Stability |
|---|---|---|
| `doit_audit_verify` | (none) | Stable |
| `doit_audit_tail` | count (optional, default 20) | Stable |
| `doit_audit_rotate` | (none) | Needs review |
| `doit_audit_query` | policy_result, policy_level, rule_id, cwd_substring, project_root, since, until, exit_code, cap, command_substring, parent_seq, limit (default 20, max 200), latest (default false), include (l3/excerpts/elicitation) | Needs review |

**Deployment and context**

| Tool | Parameters | Stability |
|---|---|---|
| `doit_check_config` | settings_path (optional) | Stable |
| `doit_repo_read` | filename (required), project_root (optional) | Needs review |

### Engine API (`engine/` package)

| Surface | Signature | Stability |
|---|---|---|
| `New(opts Options, engineOpts ...EngineOption)` | `(*Engine, error)` | Stable |
| `Options.ConfigPath` | `string` | Stable |
| `Options.ProjectRoot` | `string` | Stable |
| `Engine.Execute(ctx, req)` | `Result` | Stable |
| `Engine.Evaluate(ctx, req)` | `EvalResult` | Stable |
| `Engine.ExecuteStreaming(ctx, req, stdout, stderr)` | `Result` | Stable |
| `Engine.PolicyStatus()` | `map[string]any` | Stable |
| `Request` struct | Command, Args, Justification, SafetyArg, Cwd, Env, Approved, Retry, TimeoutSeconds, ExpectedDurationSeconds | Stable |
| `policy.Request` struct | Command, Cwd, Retry, Justification, SafetyArg, ProjectType, TimeoutSeconds, ExpectedDurationSeconds | Stable |
| `Result` struct | ExitCode, Stdout, Stderr, PolicyLevel, PolicyDecision, PolicyReason, PolicyRuleID, EscalateToken, AuditSeq | Stable |
| `Result.AuditError` | string; set when the request's audit record could not be written | Needs review |
| `EvalResult` struct | Decision, Level, Reason, RuleID, Bypassable, ScriptApproval | Stable |
| `ScriptApprovalRequest` struct | Interpreter, InterpreterPath, Path, ContentHash (the approval key), ContentPreview, SizeBytes, Args | Needs review |
| `Engine.ApproveScript(hash, pathHint, justification)` | `(*script.Approval, error)` | Needs review |
| `Engine.RevokeScriptApproval(hash)` | `error` | Needs review |
| `Engine.ListScriptApprovals()` | `([]script.Approval, error)` | Needs review |
| `Engine.ScriptApprovalStorePath()` | `string` | Needs review |
| `Engine.DurationStorePath()` | `string` | Needs review |
| `Engine.LearnDurations()` | `(int, error)` | Needs review |
| `Engine.ListCapabilities()` | `[]CapabilityInfo` | Stable |
| `Engine.AuditPath()` | `string` | Stable |
| `Engine.RotateAuditLog()` | `(archive string, error)` | Needs review |
| `Engine.RecordDecision(command, decision)` | `error` | Fluid |
| `Engine.LogElicitationEntry(opts)` | `(uint64, error)` | Fluid |
| `Engine.ProposeRules(command, decision)` | `[]RuleProposal` | Fluid |
| `Engine.WriteStarlarkRule(ruleID, source)` | `error` | Fluid |
| `Engine.StartSession(scope, description, timeout)` | `(id string, error)` | Needs review |
| `Engine.EndSession(id)` | `bool` | Needs review |
| `Engine.ActiveSession()` | `*WorkSession` | Needs review |
| `WorkSession` struct | ID, Scope, Description, StartedAt, Timeout | Needs review |
| `Engine.ProjectContext()` | `*context.ProjectContext` | Fluid |

### MCP elicitation protocol

| Phase | Trigger | Options | Stability |
|---|---|---|---|
| Phase 1 (decision) | Policy escalation or bypassable deny | Allow once, Allow always, Deny, Deny always | Stable |
| Phase 2 (promotion) | "Always" choice in Phase 1 | Starlark rules at narrow/moderate/broad generality, or decline | Fluid |
| Script approval | Unapproved shell-script invocation detected | approve, deny | Needs review |

Each MCP elicitation interaction produces its own audit-chain entry (distinct from the command's audit entry) with `policy_result` set to the user's choice:

- Phase 1 `policy_result` values: `allow_once`, `allow_always`, `deny_once`, `deny_always`
- Phase 2 `policy_result` values: `proposal_accepted`, `proposal_declined`

The `pipeline` field is `<elicitation>` for Phase 1 entries and `<elicitation-promotion>` for Phase 2 entries. All elicitation entries set `parent_seq` to the `seq` of the originating command's audit entry. The `elicitation_latency_ms` field records wall-clock time between prompt presentation and response (Phase 1 only).

### CLI flags (MCP server binary)

| Flag | Stability |
|---|---|
| `--version` | Stable |
| `--help` | Stable |
| `--help-agent` | Stable |
| `--config <path>` | Stable |

### Configuration schema (`~/.config/doit/config.yaml`)

| Field | Type | Default | Stability |
|---|---|---|---|
| `tiers.read` | bool | `true` | Stable |
| `tiers.build` | bool | `true` | Stable |
| `tiers.write` | bool | `true` | Stable |
| `tiers.dangerous` | bool | `false` | Stable |
| `audit.path` | string | `~/.local/share/doit/audit.jsonl` | Stable |
| `audit.max_size_mb` | int | `100`; the size at which the log rotates (0 = never). Until 2026-11 a full log stopped recording | Needs review |
| `audit.l3_max_chars` | int | `16384` | Needs review |
| `audit.capture_output` | string | `"on_failure"` | Needs review |
| `audit.output_excerpt_bytes` | int | `4096` | Needs review |
| `rules.<cap>.reject_flags` | []string | per-capability | Stable |
| `rules.<cap>.subcommands.<sub>.reject_flags` | []string | per-subcommand | Stable |
| `policy.level1_enabled` | bool | `true` | Stable |
| `policy.level2_enabled` | bool | `true` | Stable |
| `policy.level2_path` | string | `~/.local/share/doit/policy.json` | Stable |
| `policy.level3_enabled` | bool | `true` | Stable |
| `policy.level3_fast_model` | string | `"sonnet"` | Needs review |
| `policy.level3_model` | string | `"opus"` | Needs review |
| `policy.level3_timeout` | string | `"60s"` | Stable |
| `policy.starlark_rules_dir` | string | `""` | Stable |
| `policy.acknowledged_sibling_servers` | []string | `[]` | Needs review |

### Per-project configuration (`.doit/config.yaml`)

| Behaviour | Stability |
|---|---|
| Tighten-only tiers (can disable, cannot enable) | Stable |
| Additive rules (can add, cannot remove global rules) | Stable |
| Discovered via `Options.ProjectRoot` | Stable |
| The stdio server sets the project root to its startup working directory | Stable |

### Starlark rule contract (`.star` files)

| Global | Type | Required | Stability |
|---|---|---|---|
| `rule_id` | string | yes | Stable |
| `description` | string | no | Stable |
| `bypassable` | bool | no (default false) | Stable |
| `check` | function(command, args[, meta]) → dict or None | yes | Stable |
| `tests` | list of test dicts | yes | Stable |

Check return dict: `{"decision": "allow"\|"deny"\|"escalate", "reason": "..."}`.
Test dict: `{"command": "...", "args": [...], "expect": "allow"\|"deny"\|"escalate"[, "meta": {...}]}`.

`check` may declare two or three parameters. The 3-param form opts in
to a `meta` dict carrying `timeout_seconds`, `expected_duration_seconds`,
`justification`, and `safety_arg`. 2-param rules are unaffected.

### Three-level policy engine

| Level | Type | Stability |
|---|---|---|
| L1: Deterministic (Go rules + Starlark) | first-match-wins | Stable |
| L2: Learned patterns | policy store | Stable |
| L3a: Live LLM (fast triage, sonnet by default) | one-shot `claude -p` | Needs review |
| L3b: Live LLM (deep reasoning, opus by default) | one-shot `claude -p`, only when L3a escalates | Needs review |

Relevant config fields: `policy.level3_fast_model` (default `sonnet`),
`policy.level3_model` (default `opus`). Setting both to the same value
collapses the cascade to a single-tier.

### Audit log entry schema (JSON Lines)

| Field | JSON key | Type | Stability |
|---|---|---|---|
| Sequence number | `seq` | uint64 | Stable |
| Timestamp | `ts` | RFC 3339 UTC | Stable |
| Previous hash | `prev_hash` | string (hex SHA-256) | Stable |
| Command string | `pipeline` | string | Stable |
| Capability names | `segments` | []string | Stable |
| Tier per segment | `tiers` | []string | Stable |
| Retry flag | `retry` | bool (omitempty) | Stable |
| Exit code | `exit_code` | int | Stable |
| Error message | `error` | string (omitempty) | Stable |
| Duration | `duration_ms` | float64 | Stable |
| Working directory | `cwd` | string | Stable |
| Policy level | `policy_level` | int (omitempty) | Stable |
| Policy result | `policy_result` | string (omitempty) | Stable |
| Policy rule ID | `policy_rule_id` | string (omitempty) | Stable |
| Justification | `justification` | string (omitempty) | Stable |
| Safety argument | `safety_arg` | string (omitempty) | Stable |
| Script content hash | `script_hash` | string (omitempty) | Needs review |
| Script path | `script_path` | string (omitempty) | Needs review |
| Script arguments | `script_args` | []string (omitempty): the arguments a gated script ran with | Needs review |
| Expected duration | `expected_duration_ms` | float64 (omitempty) | Needs review |
| Timed out | `timed_out` | bool (omitempty) | Needs review |
| L3 fast-tier evidence | `l3_fast` | L3Evidence object (omitempty) | Needs review |
| L3 deep-tier evidence | `l3_deep` | L3Evidence object (omitempty) | Needs review |
| Parent sequence | `parent_seq` | uint64 (omitempty) | Needs review |
| Elicitation prompt | `elicitation_prompt` | string (omitempty) | Needs review |
| Elicitation choice | `elicitation_choice` | string (omitempty) | Needs review |
| Elicitation latency | `elicitation_latency_ms` | float64 (omitempty) | Needs review |
| Proposed rule source | `proposed_rule_source` | string (omitempty) | Needs review |
| Proposed rule generality | `proposed_rule_generality` | string (omitempty) | Needs review |
| Proposed rule ID | `proposed_rule_id` | string (omitempty) | Needs review |
| stdout excerpt | `stdout_excerpt` | string (omitempty) | Needs review |
| stderr excerpt | `stderr_excerpt` | string (omitempty) | Needs review |
| Rotated from | `rotated_from` | string (omitempty): on the first entry of a rotated log, the archive's file name | Needs review |
| Torn tail | `torn_tail` | object (omitempty): `offset`, `length`, `sha256`, `bytes` (base64, first 64 KiB) of an incomplete final line that was removed | Needs review |
| Entry hash | `hash` | string (hex SHA-256) | Stable |

### Audit log integrity

| Surface | Behaviour | Stability |
|---|---|---|
| Fail closed | A command, an approved script, or a script approval does not run or take effect unless the audit log can be extended first. The refusal says why (`Result.AuditError`, `audit_error` in MCP results) and the engine retries the log on every request, so a repaired log needs no restart. There is no option to run unaudited | Needs review |
| Record lost after the run | If the log breaks while a command runs, the result keeps the command's own exit code and sets `AuditError` / `audit_error` (the MCP result is an error) | Needs review |
| Tampering | An append refuses when the file at the path is not the one the server last used (inode), is shorter than where it left off, no longer holds the entry it last saw (seq and hash), or has entries after it that do not continue the chain | Needs review |
| Rotation | At `audit.max_size_mb`, or on `doit_audit_rotate`, the log is renamed to `<path>.<last seq>` and the new file starts with a `<audit-rotate>` entry carrying `rotated_from`. Running servers follow it without a restart. doit never deletes archives. Rotating by moving or truncating the file is treated as tampering | Needs review |
| Torn tail | A final line with no newline (a writer stopped part-way through an append) is removed by the next writer and recorded in a `<audit-torn-tail>` entry with the removed bytes | Needs review |
| Verify | `doit_audit_verify` checks the current file. A file that starts with a rotation record is checked against its archive when the archive is present: the archive's chain, the archives that archive names, and that the archive's last entry is the one the record follows. A deleted archive cannot be checked | Needs review |

**L3Evidence object** (nested within `l3_fast` / `l3_deep`):

| Field | JSON key | Type | Stability |
|---|---|---|---|
| Model name | `model` | string | Needs review |
| Rendered prompt | `prompt` | string | Needs review |
| Model response | `response` | string | Needs review |
| Latency | `latency_ms` | float64 | Needs review |
| Decision | `decision` | string (allow/deny/escalate) | Needs review |
| Reason | `reason` | string (omitempty) | Needs review |
| Truncated | `truncated` | bool (omitempty) | Needs review |
| Original prompt size | `original_prompt_bytes` | int (omitempty, only when truncated) | Needs review |
| Original response size | `original_response_bytes` | int (omitempty, only when truncated) | Needs review |

`l3_fast` is present on every entry where `policy_level == 3`. `l3_deep` is additionally present when the cascade fired both tiers (fast escalated, deep decided). Prompt and response are stored verbatim up to `audit.l3_max_chars` (default 16384) per block; when truncation occurs `truncated` is `true` and the original byte counts are recorded. Truncated strings end with `\n[…truncated, total N bytes]`.

The `pipeline` field retains its name for backwards compatibility with
older audit logs, but in v0.5.0+ it holds the full command string passed
to `sh -c` — there is no pipeline parsing at the engine level.

The `segments`/`tiers` fields contain a single-element array derived from
the first token of the command, for coarse filtering during audit queries
(`Filter.Cap`). They are not a semantic decomposition of the command and
do not reflect what the shell actually runs.

These fields are deprecated as of 🎯T17 (released in v0.6.0). New writes
populate them for backwards compatibility with log readers that use
`Filter.Cap`, but they carry no policy semantics — the engine treats the full
command string as opaque. A future major release will remove them.

Genesis hash: SHA-256 of `"doit-genesis"`.

### Safety tiers

| Tier | Value | Default | Stability |
|---|---|---|---|
| read | 0 | enabled | Stable |
| build | 1 | enabled | Stable |
| write | 2 | enabled | Stable |
| dangerous | 3 | disabled | Stable |

### Built-in capabilities (19)

All built-in capabilities expose a `RedactOutput() bool` method (always `false`
today). When `true`, the capability's stdout and stderr excerpts in the audit log
are replaced with `<redacted: capability marked sensitive>` regardless of the
`audit.capture_output` setting. This is forward-compatible scaffolding; no
built-in capability is currently marked sensitive.

| Name | Tier | Stability |
|---|---|---|
| cat | read | Stable |
| chmod | dangerous | Stable |
| cp | write | Stable |
| find | read | Stable |
| git | varies | Stable |
| go | varies | Stable |
| grep | read | Stable |
| head | read | Stable |
| ls | read | Stable |
| make | build | Stable |
| mkdir | write | Stable |
| mv | write | Stable |
| rm | varies | Stable |
| sort | read | Stable |
| tail | read | Stable |
| tee | write | Stable |
| tr | read | Stable |
| uniq | read | Stable |
| wc | read | Stable |

### Hardcoded rules (permanent, never bypassable)

| Rule | Capability | Condition | Stability |
|---|---|---|---|
| Catastrophic rm | rm | `-r`/`-R` with `/`, `.`, `..`, `~` | Stable |

### `rm` per-target tier (reflects reversibility via git-tracked status)

| Target | Tier | Stability |
|---|---|---|
| `rm <git-tracked file>` (non-recursive) | write (recoverable via `git checkout HEAD -- <path>`) | Needs review |
| `rm <untracked file>` | dangerous (irrecoverable) | Stable |
| `rm -r <anything>` | dangerous (sub-tree recovery is harder) | Stable |
| `rm <path outside any git repo>` | dangerous (conservative) | Stable |

### Default config rules (bypassable with --retry)

| Rule | Capability | Rejected flags | Stability |
|---|---|---|---|
| Parallel make | make | `-j` | Stable |
| Force push | git push | `--force`, `-f`, `--force-with-lease` | Stable |
| Hard reset | git reset | `--hard` | Stable |
| Checkout all | git checkout | `.` (with or without `--`) | Stable |
| Duration mismatch | (built-in) | `sleep N` where N > 2× `expected_duration_seconds` | Needs review |

### L2-scope duration rules (bypassable with --retry)

| Rule ID | Condition | Stability |
|---|---|---|
| `duration-anomaly` | `expected_duration_seconds` below p50/5 or above p95×5 for a pattern with ≥5 samples | Needs review |
| `timeout-too-short` | `timeout_seconds` below learned p50 for the pattern | Needs review |

### Script-hash approval gate (tier-0 pre-policy)

| Surface | Notes | Stability |
|---|---|---|
| Detection scope | `bash\|sh\|zsh <path>` (bare name resolved to the first root-owned candidate on `PATH`, or an absolute root-owned path), `./path` with a shell shebang naming a root-owned interpreter or `/usr/bin/env <shell>`; any other program named bash/sh/zsh (`./bash`) and pipelines and compound commands fall through to policy | Needs review |
| Hash | Approval key: SHA-256 over a domain tag, the interpreter's real path and the full file contents, prefixed `sha256:` (approvals keyed by contents alone, before 🎯T60, no longer match) | Needs review |
| Storage | `~/.config/doit/script-approvals.yaml` (per-user) | Needs review |
| Trust model | Blanket content-trust; bypasses L1/L2/L3 for the outer invocation; inner commands run unmediated | Needs review |
| Execution | The file is read once; the interpreter runs those bytes as `-c <bytes> <path> <args>` with `$0` = path as written. Scripts mentioning `BASH_SOURCE`, over 128 KiB, with NUL bytes, or starting with `-` or `+` are refused, as are interpreter options `-c`/`-s`/`-i`/`-o`/`-O` and long options | Needs review |
| Arguments | Passed without a shell, after POSIX quote removal. A word the shell would expand (leading `~`, `*` `?` `[`, `{`, leading `#`, `$` or backquote inside double quotes) is refused before approval | Needs review |
| Not covered by approval | Sourced files and programs the script runs, root replacing the interpreter, its start-up files (`.zshenv`, `BASH_ENV`), arguments and environment | Needs review |
| Audit rule IDs | `script-hash-approved`, `script-hash-matched`, `script-hash-pending`, `script-hash-revoked`, `script-hash-error` | Needs review |

### Learned duration statistics

| Surface | Notes | Stability |
|---|---|---|
| Storage | `~/.config/doit/duration-stats.yaml` (per-user) | Needs review |
| Aggregator | `policy.AggregateDurations(entries)` — successful non-timed-out runs only | Needs review |
| Distribution | p50 and p95 (linear interpolation) in milliseconds | Needs review |
| Keying | `(cap, subcmd, project_id)` — project_id derives from project root path; null project context shares a global bucket | Needs review |
| Anomaly thresholds | factor = 5× (expected below p50/5 or above p95×5); min samples = 5 | Needs review |
| Refresh trigger | Background piggy-back on `tryPromote`; explicit `Engine.LearnDurations()` | Needs review |

### Exit code conventions

| Condition | Exit code | Stderr | Stability |
|---|---|---|---|
| Command succeeds | 0 | (none) | Stable |
| Command fails with code N | N | (command's own stderr) | Stable |
| doit-internal error | 2 | `doit: <error>` | Stable |

## Gaps and prerequisites for 1.0

- **Threat-model loop closed**: [`docs/threat-model.md`](docs/threat-model.md)
  enumerates the safety contract; `doit_check_config` reports each of the seven
  load-bearing settings the contract depends on (v0.8.0 — 🎯T33);
  [`docs/l3-injection.md`](docs/l3-injection.md) enumerates the L3 prompt-injection
  surface, the L3 prompt is XML-tag hardened, and a 10-payload regression corpus
  lives in `internal/llm/testdata/` (v0.8.0 — 🎯T35); a startup warning fires when
  sibling MCP servers expose execution-adjacent primitives, suppressible via
  `policy.acknowledged_sibling_servers` (v0.8.0 — 🎯T34). Document review pre-1.0
  is still required, but the runtime affordances are now in place.

- **Postmortem tooling complete**: The audit log captures L3 chain-of-evidence
  (rendered prompt, model response, latency, decision — v0.9.0 🎯T37),
  elicitation outcomes and L2 promotions with `parent_seq` linkage (v0.9.0 🎯T36),
  and stdout/stderr excerpts for failure-mode commands with a forward-compatible
  `RedactOutput()` capability flag (v0.9.0 🎯T39). The new `doit_audit_query`
  MCP tool provides filter-based postmortem lookup with a `latest=true`
  shortcut for the common "what did doit just refuse" query (v0.9.0 🎯T38).
  Field-level annotations remain `Needs review` until the schema settles
  through real-world use.

- **Third-party attribution (NOTICES)**: doit's binary distributions transitively
  link Go-module dependencies (`gopkg.in/yaml.v3`, `go.starlark.net`,
  `golang.org/x/sys`, `mark3labs/mcp-go`). A `NOTICES` or `THIRD_PARTY_LICENSES`
  file enumerating each dependency with its licence text is missing. Required
  before 1.0 — distributing binaries without attribution is a licence concern
  for permissive licences with attribution clauses.

- **Elicitation phase 2 maturity**: Rule promotion via elicitation is functional
  but the proposal generation (`ProposeRules`) uses simple pattern extraction.
  Needs real-world usage to validate rule quality.
- **L3 cascade settling**: The two-tier `sonnet → opus` cascade is new. Model
  names, prompt templates, and the fast-tier confidence threshold all need
  real-world calibration before locking in. Config fields
  `level3_fast_model` / `level3_model` are Needs review.
- **Session semantics**: Work sessions (`doit_session_start`/`_end`/`_status`)
  and their effect on L3 prompting landed in v0.5.0 and have not been
  exercised at scale. The scope/description contract may tighten before
  1.0 — in particular whether expired sessions should hard-deny follow-up
  commands or silently drop the scope prefix.
- **`doit_repo_read` allowlist**: The allowlist (`.gitignore`, `Makefile`,
  `go.mod`, …) is hardcoded. Needs review before 1.0 — likely becomes
  config-driven with per-project extensions.
- **Self-audit heuristics**: `doit_self_audit` detects contradictions,
  staleness, and duplicates with fixed thresholds (90-day stale window,
  equality-based contradiction check). These thresholds will need
  validation and likely become configurable.
- **Script-hash detection scope**: The tier-0 gate fires only for
  `bash|sh|zsh <path>` and `./<path>` with a shell shebang — pipelines,
  `bash -c "…"`, and non-shell interpreters (python, node) fall through.
  Before 1.0, decide whether to broaden the scope (shared mechanism for
  other interpreters) or keep it narrow-and-documented as the contract.
- **Anomaly-rule calibration**: The duration-anomaly / timeout-too-short
  factor (5×) and minimum-sample threshold (5) are hardcoded heuristics.
  Needs real-world calibration before 1.0 — thresholds likely become
  configurable, and the "clip and warn" semantics may want refinement
  (e.g. separate thresholds for under vs. over estimate).
- **Duration store schema stability**: The YAML shape under
  `~/.config/doit/duration-stats.yaml` is marked Needs review.
  `Replace`-style full rewrites on each learn cycle work for small
  history but may evolve to incremental updates and/or a decay function.

## Out of scope for 1.0

- **Config-defined capabilities**: Declaring new capabilities in YAML.
- **Out-of-band user interface**: Approval queue, notification widgets.
