# safesh: a safe shell for agents (prototype)

Status: prototype on branch `feat/safe-shell`. Not installed, not on any
PATH, not wired into any harness, not security-reviewed. Measurements are
from 27 December 2026 on the owner's Mac.

## What it is

`safesh` is a bash-compatible shell an agent harness runs instead of
bash or zsh. It differs from a shell in two ways.

1. **It interprets the command line itself** (`mvdan.cc/sh/v3`), so it
   sees every removal and every redirection after expansion.
   `rm -rf "$UNSET"/` reaches the policy as `rm -rf /`.
2. **It starts every external program inside a kernel sandbox**
   (seatbelt, through `sandbox-exec`) built from the same policy. A
   process any number of levels down inherits it. This is the layer that
   answers 24 December, where the typed command was a test run and the
   removal happened several processes below it.

doit judges the command as typed and asks whether it should run. safesh
does not judge intent: it limits reach. They compose (doit 🎯T99 is the
deny check; this is the fence).

## Policy

Three kinds of folder, all owner-set, all compared as real paths:

| Kind | Default | Write | Remove and rename |
|---|---|---|---|
| Temp | `/tmp`, `/var/folders`, `$TMPDIR` | yes | yes |
| State | `~/.t3`, `~/.claude*`, `~/.codex`, `~/.local`, caches, `/opt/homebrew` | yes | yes |
| Projects | `~/work`, `~/worktrees`, `~/think`, `/Volumes/Storage/worktrees` | yes | only inside the project the command runs in or names |
| everything else | rest of home, `/Applications`, other volumes | no | no |

"The project" is the nearest folder with a `.git` entry at or above the
working folder, plus each project an argument names, plus a worktree's
git folder in its main repository. So a stray `rm -rf` of the home
folder from a test in checkout A can take A's working files, the caches
and the temporary folders, and nothing else: not another repository,
not Documents, not dotfiles or keys.

Refused before anything starts, whatever the folder lists say: removing
`/`, the home folder or anything above it, a policy folder itself, a
folder holding several repositories, or a repository's main checkout
(a worktree may be removed). The interpreter knows `rm`, `rmdir`,
`unlink`, `shred`, `trash`, `mv` and `find … -delete`/`-exec rm`, seen
through `sudo`, `env`, `nice`, `timeout`, `command` and similar
wrappers. Any other program is the kernel's job.

The policy lives in code in the prototype (`DefaultPolicy`). The real
thing reads one owner file outside every writable folder
(`~/.config/safesh/policy.yaml`), which the guard itself keeps agents
from editing.

## What runs where

| Thing | Handling |
|---|---|
| Builtins, expansion, control flow | The interpreter, in process |
| `> file`, `>> file` | Policy check on the expanded path, then opened by the interpreter |
| External program | Policy check on the expanded arguments, then `sandbox-exec -p <profile> program …` |
| `sh -c`, `bash -c`, `bash script` | Re-enters safesh, so the policy follows into nested shells |
| Script with a `#!` line | Runs under its own interpreter, inside the kernel guard |
| Named self-sandboxing program (`swift build/test/run/package`, `sandbox-exec`, `writ`, `codex`) | Started outside the kernel guard, because seatbelt does not nest. Interpreter checks still apply. Logged as `unguarded` with the reason |
| safesh started inside a sandbox | Detected (a create in `/var/db` answers EPERM instead of EACCES); programs start directly and inherit the outer sandbox |

There is no opt-out an agent can take. The unguarded list is the
owner's, by program name and leading arguments.

## What an agent sees

A refusal names the real path, says nothing changed, and says a retry
will fail the same way:

```
safesh: REFUSED, nothing was changed: rm -rf /Users/x/
  what:    remove /Users/x
  why:     After expansion the command names this path; a variable in it was probably empty or unset. It is the home folder, or a folder above it.
  instead: Name the exact file or folder inside one project that you mean.
  This is a fixed rule, not a permission prompt. The same command, sudo, another
  spelling or another tool will be refused or blocked the same way. Do not retry.
  If the task truly needs this, stop and tell the owner what you need and why.
  The rest of this command line did not run.
```

Exit status 126. A refusal ends the whole command line, because what
follows was written expecting the refused step to have happened.

A kernel denial reaches the agent as the program's own "Operation not
permitted". safesh cannot see which call was denied (the system log
query takes 3 s), so when a guarded program fails it adds one line
saying the guard exists and that sudo, chmod and retries cannot change
it, and points at `safesh --explain`, which prints the policy as it
applies from the current folder.

## Log

JSON lines in `~/Library/Logs/safesh/safesh.jsonl`, which no guarded
program can write. One `run` line per command (folder, command, exit
status, milliseconds, programs started, harness), plus `refused` (path,
reason, arguments) and `unguarded` (program, reason). Kernel denials are
not in it; see limits.

## Installing it for each harness (nothing here is done)

| Harness | Route | Verified |
|---|---|---|
| Claude Code | `CLAUDE_CODE_SHELL_PREFIX=/path/safesh-prefix` in the process environment or the `env` block of settings. Claude runs `prefix '<its wrapper>'`; the wrapper sources a shell snapshot, runs `eval '<agent command>'` and writes the working folder to a file. safesh interprets that wrapper as is. | Yes, by a throwaway `claude -p` with a logging prefix: one argument, the wrapper. safesh runs the captured wrapper. **Hooks and MCP server commands also go through the prefix** (the probe logged both), so the real thing needs an owner list of harness commands to pass through; the prototype would interpret and guard them. The binary's strings say Claude vouches for a prefix only when it is an absolute path outside what the session can write. |
| T3 → Claude | A provider instance whose `binaryPath` is a launcher that exports the variable and runs `claude`; one worker can be trialled without touching Claude's settings. | The setting exists (`providerInstances/claudeAgent/config/binaryPath`). Not tried: it changes a harness setting. |
| Codex | Codex runs the user's login shell by absolute path; no config key changes that. Its `exec_command` tool takes a `shell` argument the model may set, which is asking the model, not enforcing. Use Codex's own seatbelt mode (`sandbox_mode = "workspace-write"` with writable roots generated from the same policy file). | Read from the 0.179.0 binary only. Nothing run. |
| Cursor | Unknown. `cursor-agent` is a Node program; how it picks a shell is not established. | No. |
| PATH entry named `bash` | Catches `bash -c` and `bash script` inside any command, in every harness, but not the harness's own first shell, which is started by absolute path. Worth having only as a second layer. | By reasoning; the prefix test shows the absolute path. |

## Compatibility, measured

Sample: 3,000 distinct Claude Code Bash commands (of 84,126 in the last
7 days) and 1,000 distinct Codex commands (of 3,207 in the last 21
days), chosen at random with a fixed seed. Each was parsed and then
interpreted dry: programs to a fake that starts nothing, writes to
nowhere. Nothing from the sample was run.

| Result | Count |
|---|---|
| Interpreted with nothing unsupported | 3,986 (99.65%), of which 3 are polling loops cut off at 3 s |
| Accepted but behaves differently: `$pipestatus` (zsh, 9) and `$PIPESTATUS` (2) are empty | 11 |
| Syntax error: zsh `${(f)var}` (1), a command that is broken in bash and zsh too (1) | 2 |
| Unsupported: a file descriptor above 2 (`3>&1`) | 1 |

A dry run shows the language is covered, not that results match. For
that, 75 constructs agents use (heredocs, pipes, `$(…)`, `&&`, loops,
`set -e`, `set -u`, pipefail, arrays, `[[ ]]`, process substitution,
traps, background jobs, parameter expansion, redirections) run under
`/bin/bash` and under safesh with harmless programs, comparing output
and exit status: 75 of 75 match (`TestAgentShellMatchesBash`).

Fixed on the way: `>|` (Claude's wrapper uses it), zsh `${=var}`
(translated to `$var`; 4 in the sample), and `printf` with a precision,
which the interpreter's builtin rejects (handed to `/usr/bin/printf`).

Known gaps, pinned by `TestKnownGapsStillDiffer`: `PIPESTATUS`, file
descriptors above 2. Both need a change in `mvdan.cc/sh`. `PIPESTATUS`
is the one that matters here: the owner's agents write
`cmd | tail; echo ${pipestatus[1]}` about once in 400 commands, and
under safesh it prints nothing instead of failing.

Policy refusals in the same 4,000: 3 real (a LaunchAgent plist, a log
under `~/.t3-rescue`, an `rm -f` of a folder of repositories) and 3
artefacts of the fake printing nothing. The kernel layer's refusal rate
on real work is not measured by a dry run; that needs the trial.

## Cost, measured

Median of 20 to 200 runs, machine under load (load average about 22):

| Command | bash | safesh | Difference |
|---|---|---|---|
| Builtin only | 3.0 ms | 6.9 ms | +3.9 ms |
| One program | 4.1 ms | 17.5 ms | +13.4 ms |
| Pipeline of 3 programs | 7.4 ms | 18.2 ms | +10.8 ms |
| 100 programs in a loop | 338 ms | 1,129 ms | +7.9 ms each |
| `git status \| head` | 11.8 ms | 22.0 ms | +10.2 ms |

`sandbox-exec` alone costs 6.7 ms a start with a trivial profile and
7.4 ms with the full one, so the floor is the sandbox start, not the
policy. A launcher that applies the profile in process instead of
through `sandbox-exec` might save some of it; not tried.

## The 24 December replay

`TestStrayRemovalSeveralProcessesDown`: the command is the test binary;
three re-executions down it calls `os.RemoveAll` on a stand-in home in
the test's temporary folder. Under safesh the stand-in Documents, keys,
dotfile, the other repository (with its `.git`), loose notes and the
worktree survive. The project the command ran in loses its working
files and the cache is emptied, which is what the policy allows, and
is the proof the removal really ran. Started from a folder in no
project, nothing in the projects folder is lost at all.

## Limits

- Writes are not scoped to the project, only removals and renames. A
  program can still truncate or overwrite a file in another repository.
  The task guard (plan step 7) narrows that.
- Inside the project, everything is removable, `.git` included.
  Snapshots and pushes are the recovery there.
- A command that names another project brings it into reach.
- An atomic save (write a temporary file, rename over) into a project
  the command neither runs in nor names is denied, because rename needs
  the removal right. Expected to be rare; the trial will say.
- Programs on the unguarded list have no kernel fence.
- File-edit tools, hooks and MCP servers are not shell commands.
- This stops mistakes. An agent that wants out can ask an unguarded
  program to do the work; each such start is in the log.
- macOS only. `sandbox-exec` is deprecated by Apple but is what Chromium,
  SwiftPM, Codex and Jevons use.

## Tests

- `policy_test.go`, `shell_test.go`: a recorder in place of the program
  starter; nothing is started. Twenty-five spellings of the destructive
  class are refused before any start.
- `guard_test.go`, `bash_test.go`: real programs, each through
  `guardedOnly`, which starts only what the shell put inside the guard,
  under a policy that opens only the test's temporary folder. Listed in
  `exec_ratchet_test.go`. They skip when the test run is itself inside a
  sandbox.
- `internal/safesh/compat`: the dry-run measurement tool.
