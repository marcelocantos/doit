# doit

An agentic gatekeeper for [Claude Code](https://docs.anthropic.com/en/docs/claude-code).
doit is an MCP server that mediates all command execution through a three-level
policy engine with tiered safety controls, Starlark rules, and an audited
execution trail.

## Why

Claude Code's `Bash` tool is powerful but blunt — any command can run with no
guardrails beyond the user clicking "allow". doit sits in between, providing:

- **Three-level policy engine** — L1 deterministic rules (Go + Starlark) →
  L2 learned patterns → L3 live LLM evaluation
- **Safety tiers** — each capability is classified as read, build, write, or
  dangerous. Dangerous operations (rm, chmod, git push) are disabled by default.
- **Interactive policy decisions** — when the policy engine escalates, the user
  is prompted directly via MCP elicitation with Allow once / Allow always /
  Deny / Deny always options
- **Rule promotion** — "Always" decisions can generate permanent Starlark rules
  at varying generality levels
- **Per-project config** — projects can tighten global policy via
  `.doit/config.yaml` (can add rules, cannot loosen)
- **Tamper-evident audit log** — every invocation is recorded in a SHA-256
  hash-chained log

## Install

### Homebrew

```sh
brew install marcelocantos/tap/doit
```

On macOS the release archive, and the formula's keg, also carry `safesh`,
a prototype guard shell for agents, and its launcher. It is not put on
`PATH`; [docs/safesh.md](docs/safesh.md) says what it is and where it has
to be installed to be of use.

### From source

Requires Go 1.25+.

```sh
git clone https://github.com/marcelocantos/doit.git
cd doit
make install
```

## Quick start

Register doit as an MCP server in Claude Code:

```sh
claude mcp add --scope user --transport stdio doit -- doit
```

Restart your Claude Code session. doit's MCP tools will be available
automatically.

## MCP tools

**Core execution**

| Tool | Purpose |
|---|---|
| `doit_execute` | Execute a command through the policy engine |
| `doit_dry_run` | Evaluate a command without executing (policy check only) |
| `doit_approve` | Validate an approval token for an escalated command |

**Work sessions** — declare a scope so L3 evaluations reuse it for faster decisions

| Tool | Purpose |
|---|---|
| `doit_session_start` | Start a scoped work session |
| `doit_session_end` | End the active session |
| `doit_session_status` | Show the active session |

**Policy inspection and management**

| Tool | Purpose |
|---|---|
| `doit_policy_status` | Show policy engine state |
| `doit_policy_list` | List L2 learned policy entries |
| `doit_policy_delete` | Delete an L2 entry by ID |
| `doit_policy_review` | List L2 entries overdue for review |
| `doit_self_audit` | Audit the rule set for contradictions, stale entries, and missing Starlark IDs |
| `doit_list_capabilities` | List capabilities and their safety tiers |
| `doit_approvals_list` | List approved shell-script content hashes |
| `doit_approvals_revoke` | Revoke a script-content-hash approval |
| `doit_durations_list` | List learned per-pattern duration statistics |

**Audit log**

| Tool | Purpose |
|---|---|
| `doit_audit_verify` | Verify audit log hash chain integrity |
| `doit_audit_tail` | Show recent audit log entries |
| `doit_audit_rotate` | Archive the audit log now; the new file continues the chain |
| `doit_audit_query` | Filtered lookups for postmortem analysis (by result, level, rule, cwd, cap, time range, exit code, and more) |

**Deployment and context**

| Tool | Purpose |
|---|---|
| `doit_check_config` | Verify deployment config against the threat-model safety contract (every load-bearing setting reported with its safety-model interpretation) |
| `doit_repo_read` | Read an allowlisted project file for L3 claim verification |

Commands are passed as shell strings and executed via `sh -c`, so shell
features (pipes, redirects, `&&`, `||`) work naturally — doit does not parse
the command at the engine level, leaving composition to the shell.

## Safety tiers

| Tier | Examples | Default |
|---|---|---|
| read | cat, grep, head, ls, tail, wc, find, git status | enabled |
| build | make, go build | enabled |
| write | cp, mv, mkdir, tee, git add/commit | enabled |
| dangerous | rm, chmod, git push/reset/clean | **disabled** |

Tiers are configured in `~/.config/doit/config.yaml`:

```yaml
tiers:
  read: true
  build: true
  write: true
  dangerous: false
```

## Rules

### Default rules

| Capability | Blocked | Why |
|---|---|---|
| `make` | `-j`, `--jobs` | Parallel make can mask errors |
| `git push` | `--force`, `-f`, `--force-with-lease`, a `+` or `:` refspec, `--mirror`, `--delete`/`-d`, `--prune` | Force-push or deletion destroys remote history |
| `git reset` | `--hard` | Discards uncommitted changes |
| `git checkout` / `git restore` | `.`, `:/` and other whole-tree pathspecs, `checkout -f` | Silently discards all changes |
| `rm` | `-rf /`, `-rf .`, `-rf ..` and other ancestors, `-rf ~`, system directories, also via `xargs`, `find -exec`, `find -delete` | Catastrophic deletion (hardcoded, cannot be bypassed) |

### How rules read a command

Rules judge what `sh -c` will run, not the text as written. doit reads the
command the way the shell does: every simple command it can run (after
`&&`, `||`, `;`, `|`, `&` and newlines, inside `( )`, `{ }`, `if`/`for`/
`while`/`case`, function bodies, `$( )`, backquotes and here-documents,
behind `sudo`, `env`, `command`, `exec`, `nice`, `nohup`, `time` and the
like, inside `eval` and `sh -c` strings, as the command `xargs` and
`find -exec` run, and after git's global options and `-c alias.*`), with
quotes removed. So `rm -rf '/'`, `rm -rf /"usr"` and `echo ok && sudo rm
-rf /` are the permanently blocked `rm -rf /` and `rm -rf /usr`, and
`git -C . push origin +main` is a forced push. Long options match as any
prefix git or getopt would accept (`--force-w`, `--h`, `--jobs`).

A word the shell expands (a variable, a command substitution, a glob, a
brace or tilde expansion) has no known value before the shell runs. Deny
rules treat it as possibly matching: `rm -rf "$DIR"`, `rm -rf /us?` and
`eval "$CMD"` are permanently blocked, and `git push $FLAGS` is denied
(bypassably) as a possible force-push. Allow rules never vouch for it: a
command is allowed by L1 only when every command in it is allowed and it
contains nothing doit cannot see (no expansions, substitutions,
assignments or redirections). A command doit cannot parse the way sh
would is permanently blocked (`deny-unreadable`), because it could be any
command.

### Rule types

- **Hardcoded rules** block permanently catastrophic operations. Cannot be
  bypassed.
- **Config rules** block risky-but-sometimes-needed operations. The user is
  prompted via elicitation to allow or deny.
- **Starlark rules** — custom L1 rules in `.star` files with embedded test
  cases. Can be generated via the rule promotion flow.

### Custom rules

Override default rules in `~/.config/doit/config.yaml`:

```yaml
rules:
  make:
    reject_flags: ["-j"]
  git:
    subcommands:
      push:
        reject_flags: ["--force", "-f", "--force-with-lease"]
      reset:
        reject_flags: ["--hard"]
```

### Per-project policy

The MCP server uses its startup working directory as the project root.
Start it from the repository whose `.doit/config.yaml` and allowlisted files
it should read. Project configuration can add deny rules to the global
rules. Commands inferred from repository markers still go through policy
evaluation.

## Shell-script content-hash approval

Inspecting a single `bash foo.sh` invocation tells the policy engine
nothing about what the script will do once it runs. doit adds a tier-0
gate (before L1/L2/L3) that fires on plain shell-script invocations and
asks the user for an explicit approval keyed by SHA-256 of the script
contents together with the interpreter that runs them.

- First encounter: doit elicits the user with the resolved path, size,
  hash, and content preview.
- Subsequent runs with the same content bypass the prompt.
- Modifying the script changes the hash and forces re-approval.
- Approvals persist in `~/.config/doit/script-approvals.yaml` (per
  user; keyed by content so they work across projects).

Scope: the gate fires for `bash|sh|zsh <path>` and `./<path>` when
the file has a shell shebang. Pipelines, compound commands and
non-shell interpreters (python, node) fall through to normal policy.
Interpreter options that take an argument or change where commands come
from (`-s`, `-i`, `-o`, `-O`, long options) are refused.

Accepted interpreters: `bash`, `sh` or `zsh` written without a path
resolve to the first one on doit's `PATH` that only root can change
(`/bin/bash`, not a user-owned Homebrew `bash` or one in `~/.local/bin`),
and doit runs that file directly, never a fresh `PATH` lookup. An
absolute path is accepted when only root can change it. A shebang's
interpreter must be such a path, or `/usr/bin/env` with a bare name,
resolved the same way. Any other program named `bash`, `sh` or `zsh`
(`./bash`, `/tmp/bash`) is an ordinary program: the command goes to
policy like any other. A bare name with no root-owned candidate on
`PATH`, or a script whose shebang names a user-owned interpreter, is
refused. The approval prompt shows the resolved interpreter path, and
approving `sh run.sh` does not approve `bash run.sh`.

`bash -c '…'`, `sh -c '…'` and `zsh -c '…'` are refused on purpose:
inline code is not a script file whose content can be approved, and the
wrapper hides the real command from policy (L1 rules read the first
word, so `bash -c 'rm -rf /'` would not meet the `rm` rule). doit
already runs every command with `sh -c`, so send the inner command
itself; policy then checks it like any other. For syntax `sh` lacks,
put the code in a script file and approve its content.

Arguments: the gate passes arguments to the script itself, with no shell
in between, so it accepts only words the shell would pass unchanged.
Quotes and backslashes work as in `sh`, including empty arguments
(`""`). A word the shell would expand is refused before approval, with
the word named: a leading `~`, a glob (`*`, `?`, `[`), a brace
(`{a,b}`), a leading `#`, or `$` or a backquote inside double quotes.
Quote the word to pass it literally (`'*.txt'`), or write out what it
should expand to. The approval prompt shows the arguments the script
will receive.

Execution: doit reads the script once and runs exactly the bytes it
hashed, as `<interpreter> [options] -c <bytes> <path> <args>`. Writing
to the file after the check cannot change what runs, and `$0` is the
path as you wrote it, so `dirname "$0"` finds the script's siblings.
bash leaves `BASH_SOURCE` empty in this mode, so scripts that mention
`BASH_SOURCE` are refused (use `$0`), as are scripts over 128 KiB,
containing NUL bytes, or starting with `-` or `+` (the interpreter
would read such a script as an option, not as code).

Trust model: approving a script is blanket content-trust. Commands
*inside* the script are not evaluated by the policy engine. Read the
preview carefully before approving. Use `doit_approvals_list` to
inspect and `doit_approvals_revoke` to rescind.

What an approval does **not** cover. doit approves and runs the
script's own bytes; everything else the run depends on is outside it:

- **Files the script sources or runs** (`. ./lib.sh`, `source`, other
  scripts and programs it calls), and anything it reads at run time,
  including its own path (`exec "$0"`, `cat "$0"`).
- **The interpreter's own updates.** The gate runs only an interpreter
  that only root can change (the file and every directory above it are
  owned by root and not writable by group or others), and an approval is
  for that interpreter and those bytes together. A root-owned interpreter
  that root replaces (an OS update) is not detected.
- **The interpreter's start-up files.** zsh reads `/etc/zshenv` and
  `~/.zshenv` (or `$ZDOTDIR/.zshenv`) before every script; bash reads
  the file named by `BASH_ENV` when that is set in doit's environment.
  macOS `sh` reads neither when running a script.
- **Arguments and environment.** Approval is by content: later runs of
  the same bytes with other arguments are not asked again. Each run's
  arguments are recorded in the audit log (`script_args`).

## Time expectations

`doit_execute` and `doit_dry_run` accept two optional time-expectation
fields:

- `timeout_seconds` — hard ceiling. If set, doit kills the entire
  process group on expiry (SIGKILL, exit code 137).
- `expected_duration_seconds` — soft estimate, recorded in the audit
  log. Used by learning and anomaly detection.

```json
{"command": "curl https://slow.example.com/data", "timeout_seconds": 30}
{"command": "make test", "expected_duration_seconds": 15}
```

doit learns typical per-pattern durations from successful audit
entries (grouped by capability + subcommand) and persists p50/p95 in
`~/.config/doit/duration-stats.yaml`. Two bypassable rules use the
learned distribution:

- `flag-duration-mismatch` (L1) — `sleep N` where N > 2 ×
  `expected_duration_seconds`.
- `duration-anomaly` (L2) — agent's `expected_duration_seconds` below
  p50/5 or above p95×5 for a pattern with ≥5 samples.
- `timeout-too-short` (L2) — `timeout_seconds` below learned p50.

All three are skipped under `--retry`. Inspect the learned store via
`doit_durations_list`.

## Audit log

Every invocation is recorded in a hash-chained append-only log at
`~/.local/share/doit/audit.jsonl`. Use `doit_audit_verify` to check integrity
and `doit_audit_tail` to view recent entries.

- **Nothing runs unaudited.** Before a command (or an approved script)
  starts, doit checks that the log can be extended. If it cannot, the
  command is refused with the reason in `audit_error`. The check repeats
  on every request, so once the log is fixed commands run again without
  restarting doit. If the log breaks *while* a command runs, the result
  keeps the command's own exit code and reports `audit_error`.
- **Tampering stops commands.** Each doit server remembers the file it
  last wrote to, where it left off, and the hash of the last entry it
  saw. A log that was truncated, rewritten, deleted or swapped for
  another file is refused until it is restored (or doit is restarted,
  which accepts the log as it then is).
- **Rotation.** At `audit.max_size_mb` (default 100), or on
  `doit_audit_rotate`, the log is renamed to `audit.jsonl.<last seq>`
  and the new file starts with an entry that chains to the archive.
  Running servers follow the rotation. doit never deletes archives.
  Do not rotate with `mv`, `logrotate` or truncation: doit cannot tell
  that from tampering.
- **Crashes.** A final line cut off mid-write is removed by the next
  writer and recorded, bytes included, in an `<audit-torn-tail>` entry.

What the chain cannot do: it is an unkeyed hash chain in a file you own,
so anyone with write access can rewrite the whole log consistently while
no doit server is running, and nothing in the log proves which process
wrote an entry. See the threat model in
[docs/safety-integration-2026-11-20.md](docs/safety-integration-2026-11-20.md#audit-log-integrity).

## Configuration

Config file: `~/.config/doit/config.yaml`

```yaml
tiers:
  read: true
  build: true
  write: true
  dangerous: false

audit:
  path: ~/.local/share/doit/audit.jsonl
  max_size_mb: 100

policy:
  level1_enabled: true
  level2_enabled: true
  level3_enabled: false
  starlark_rules_dir: ""

rules:
  make:
    reject_flags: ["-j"]
  git:
    subcommands:
      push:
        reject_flags: ["--force", "-f", "--force-with-lease"]
      reset:
        reject_flags: ["--hard"]
```

All fields are optional — doit uses sensible defaults when no config file exists.

## Security model

doit's policy engine, audit log, and safety tiers only work if **doit is the
sole execution path** for agent commands. If an agent retains direct Bash
access alongside doit, all controls are bypassable.

To enforce this in Claude Code, deny the `Bash` tool in your settings:

```json
{
  "permissions": {
    "deny": ["Bash"]
  }
}
```

Place this in `.claude/settings.json` (project scope) or
`~/.claude/settings.json` (user scope). With Bash denied and doit registered
as an MCP server, agents must route all command execution through
`doit_execute` — where every invocation is evaluated by the policy engine and
recorded in the audit log.

Once configured, use `doit_check_config` to verify the deployment against the
[threat-model safety contract](docs/threat-model.md#configuration-assumptions).
The check reports each load-bearing setting with its safety-model interpretation:
- `Bash` deny-list entry (§1) and doit MCP registration (§2) — `[FAIL]` if missing
- Sibling MCP servers (§3), dangerous-tier state (§4), policy-store permissions
  (§5), L3 model overrides (§6), and per-project config presence (§7) — reported
  with `[OK]` / `[INFO]` / `[WARN]` so weakened settings stand out from items the
  threat model labels "user's responsibility"

## Agent integration

If you use an agentic coding tool (Claude Code, Cursor, Copilot, etc.), see
[`agents-guide.md`](agents-guide.md) for a concise MCP tool reference. The
binary also prints the guide alongside its CLI reference via `doit
--help-agent` — useful when an agent can run the binary but hasn't cloned the
repo.

## License

Apache 2.0 — see [LICENSE](LICENSE).
