# safesh: a safe shell for agents (prototype)

Status: ready for a one-worker trial on branch `feat/safe-shell`. Not
installed, not on any PATH, not registered in any harness, and not yet
security-reviewed. Measurements are from 27 December 2026 on the owner's
Mac (macOS 26, Claude Code 2.1.358).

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

The policy is one owner file, `~/.config/safesh/policy.yaml`. Without
one safesh uses the default built into the binary
(`internal/safesh/default_policy.yaml`; `safesh --default-policy` prints
it), which holds the values below. The file names folders and commands;
nothing in it is a pattern. All paths are compared as real paths.

| Key | Default | Write | Remove and rename |
|---|---|---|---|
| `temp` | `/tmp`, `/var/tmp`, `/var/folders` | yes | yes |
| `state` | `~/.t3`, `~/.claude`, `~/.claude_canticode`, `~/.codex`, `~/.local`, caches, `/opt/homebrew` | yes | yes |
| `projects` | `~/work`, `~/worktrees`, `~/think`, `/Volumes/Storage/worktrees`, `~/.t3/worktrees`, `~/.codex/worktrees` | yes | only inside the project the command runs in or names |
| `write_no_remove` | `~/.t3-rescue`, `~/Library/LaunchAgents` | yes | never |
| `never_remove` | empty | (as the folder it is in) | never, with everything inside and every folder above |
| everything else | rest of home, `/Applications`, other volumes | no | no |

A projects folder inside a state folder keeps the projects rule
(`~/.t3/worktrees` inside `~/.t3`).

"The project" is the nearest folder with a `.git` entry at or above the
working folder, plus each project an argument names, plus a worktree's
git folder in its main repository when that lies in a projects folder.
So a stray `rm -rf` of the home folder from a test in checkout A can
take A's working files, the state folders and the temporary folders,
and nothing else: not another repository, not Documents, not dotfiles
or keys.

Refused before anything starts, whatever the folder lists say: removing
`/`, the home folder or anything above it, a listed folder itself, a
`write_no_remove` or `never_remove` path or anything in or above one, a
folder holding several repositories, or a repository's main checkout (a
worktree may be removed). The interpreter knows `rm`, `rmdir`, `unlink`,
`shred`, `trash`, `mv` and `find … -delete`/`-exec rm`, seen through
`sudo`, `env`, `nice`, `timeout`, `command`, `sandbox-exec` and similar
wrappers. Any other program is the kernel's job.

### A file no guarded program can write

- The path is fixed: `.config/safesh/policy.yaml` under the account's
  home folder, which is read from the user database, not from `$HOME`.
  No environment variable and no flag moves it, because an agent's
  command can set both and a nested shell would obey them.
- The file must lie outside every folder it lets commands write. So the
  kernel guard denies every guarded program the write, and the
  interpreter refuses a redirection or `mv` onto it.
- The file and its folder must not be writable by group or others, and
  must belong to this account or to root.
- A file that is there and faulty (does not parse, unknown key, relative
  path, a writable folder that is or holds the home folder, a program
  given by name, a log inside a writable folder) stops safesh: every
  command exits 126 with the reason. A weaker policy is never put in
  its place. Only a file that does not exist means the default.
- `safesh --check` reads the policy in force and warns about what the
  loader allows but the owner should know: a safesh binary or an
  unguarded program inside a writable folder.

What this does not cover: the harness's own file tools (Claude Code's
Edit and Write) are not programs safesh starts. Keep them off the file
with deny rules in Claude's settings, or have root own the file and its
folder; see the trial steps.

## What runs where

| Thing | Handling |
|---|---|
| Builtins, expansion, control flow | The interpreter, in process |
| `> file`, `>> file` | Policy check on the expanded path, then opened by the interpreter |
| External program | Policy check on the expanded arguments, then `sandbox-exec -p <profile> program …` |
| `sh -c`, `bash -c`, `bash script` | Re-enters safesh, so the policy follows into nested shells |
| Script with a `#!` line | Runs under its own interpreter, inside the kernel guard |
| Listed self-sandboxing program (`unguarded_programs`: `/usr/bin/swift build/test/run/package`, `/usr/bin/sandbox-exec`, `~/.local/bin/codex`) | Started outside the kernel guard, because seatbelt does not nest. Matched by the program file's real path, not its name: `./swift build` is guarded. Interpreter checks still apply. Logged as `unguarded` with the reason |
| Listed project command (`unguarded_commands`) | The same, for one command in one project: the expanded words must equal `argv` (or begin with it, with `more_args: true`) and the working folder must be in the project's main checkout or one of its worktrees. For make targets that start their own sandbox (Jevons `scripts/sandbox.py`). Logged as `unguarded` |
| Listed harness command (`passthrough`) | Run by `/bin/bash -c` as it is, outside the guard. See below. Logged as `passthrough` |
| safesh started inside a sandbox | Detected (a create in `/var/db` answers EPERM instead of EACCES); programs start directly and inherit the outer sandbox |

The unguarded lists are the owner's. `sandbox-exec` on the default list
is an opening any command can use (it applies whatever profile it is
given); it is there because scripts call it, and the trial log will say
whether anything does.

### Harness commands pass through by exact match

With `CLAUDE_CODE_SHELL_PREFIX` set, Claude Code runs three kinds of
command through the prefix, each as one argument (captured with a
logging prefix on 2.1.358):

| Kind | The argument |
|---|---|
| Hook | the hook's command string as written in settings |
| MCP server | its command and arguments joined, shell-quoted: `python3 /path/mcp.py --name 'a b'` |
| Agent's Bash command | Claude's wrapper: `source <snapshot> … && eval '<the command, quoted>' < /dev/null && pwd -P >| /tmp/claude-XXXX-cwd` |

A `passthrough` entry is compared with the whole argument, byte for
byte. No pattern, no trimming, no prefix. A match is run by `/bin/bash`;
anything else is interpreted and guarded, so an unlisted hook or MCP
server still runs, inside the guard.

Why an agent's command cannot match:

1. The agent's text is never the argument. It arrives quoted inside the
   wrapper, whose head and tail the harness writes. The argument can
   equal an entry only if the entry is itself a wrapper, and the loader
   refuses any entry that ends the way the wrapper does
   (`pwd -P >| <file>`).
2. If a harness ever handed an agent's command over bare, a match would
   mean the agent typed exactly the owner's command and nothing more:
   one more byte and it is not a match. What runs unguarded is the
   owner's text either way.
3. Only the harness's own start can pass through. When a command starts
   a shell (`bash -c`, `sh script`, or safesh by its own path), safesh
   re-enters itself with `--nested` as the first argument, and a nested
   safesh never passes through. A copy of the binary run from elsewhere
   is an ordinary program: it starts inside the kernel guard, and so
   does whatever it passes through.

Tests: `TestPassThroughIsTheWholeListedCommandOnly` (wrapped agent
commands, including the listed command itself and attempts to close the
wrapper's quote early; near misses), `TestOnlyTheHarnessStartPassesThrough`
(the entry point), and the haiku run below, where the agent typed a
listed hook command and the log shows it as a guarded `run`.

What it trusts: the listed command's own files. `python3
~/.claude/hooks/house-rules.py` runs a script in a state folder, which a
guarded command may rewrite.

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
permitted". safesh cannot see which call was denied. A cheaper way than
the log query to name the path was looked for in the kernel, and there
is none:

- A `(trace "file")` line in the profile is accepted and writes nothing.
- `(with report)` is rejected on a deny rule.
- The system log holds no line for a denial under a profile applied by
  `sandbox-exec` on this macOS (other sandboxes' denials are there; a
  query takes 0.7 to 2.3 s), so the log query would not have named the
  path either.

So the note after a failed guarded program is built from the command
itself, at no cost unless a program fails: each path among its
arguments that its guard denies, with the reason (read-only; write but
no removal; another project). It is worded as the likely cause. With no
such path it is one line pointing at `safesh --explain`, which prints
the policy as it applies from the current folder, and it says what a
nested-sandbox failure (`sandbox_apply: Operation not permitted`)
means. A path the program reached without being given it (a test
several processes down) is not named.

## Log

JSON lines in the policy's `log` file (`~/Library/Logs/safesh/safesh.jsonl`),
which must lie outside every writable folder. One `run` line per command
(folder, command, exit status, milliseconds, programs started, harness),
plus `refused` (path, reason, arguments), `unguarded` (arguments, reason)
and `passthrough` (command, reason). Kernel denials are not in it.

Harness commands that were interpreted and guarded, and so are
candidates for the pass-through list if one fails:

```sh
jq -r 'select(.event=="run" and (.command|startswith("source ")|not)) | .command' \
  ~/Library/Logs/safesh/safesh.jsonl | sort | uniq -c | sort -rn
```

## Installing it for each harness (nothing here is done)

| Harness | Route | Verified |
|---|---|---|
| Claude Code | `CLAUDE_CODE_SHELL_PREFIX=/path/safesh-prefix` in the process environment or the `env` block of settings. Claude runs `prefix '<its wrapper>'`; the wrapper sources a shell snapshot, runs `eval '<agent command>'` and writes the working folder to a file. safesh interprets that wrapper as is. | Yes, by a throwaway `claude -p` through the launcher. Hooks and MCP server commands also go through the prefix; see the pass-through list. The binary's strings say Claude vouches for a prefix only when it is an absolute path outside what the session can write. |
| T3 → Claude | A provider instance whose `binaryPath` is the launcher `cmd/safesh/claude-safesh`, which checks the policy, exports the variable and runs `claude`. One worker can be trialled without touching Claude's settings. Steps below. | The launcher is tested by hand with a throwaway `claude -p` on haiku (below). Not registered in T3: whether T3 starts a shell script as `binaryPath` is the first thing the trial shows. |
| Codex | Codex runs the user's login shell by absolute path; no config key changes that. Its `exec_command` tool takes a `shell` argument the model may set, which is asking the model, not enforcing. Use Codex's own seatbelt mode (`sandbox_mode = "workspace-write"` with writable roots generated from the same policy file). | Read from the 0.179.0 binary only. Nothing run. |
| Cursor | Unknown. `cursor-agent` is a Node program; how it picks a shell is not established. | No. |
| PATH entry named `bash` | Catches `bash -c` and `bash script` inside any command, in every harness, but not the harness's own first shell, which is started by absolute path. Worth having only as a second layer. | By reasoning; the prefix test shows the absolute path. |

## The launcher run (27 December 2026)

A test build (`-ldflags "-X main.policyFile=…"`, which fixes the policy
path in the binary; `--version` says `TEST BUILD`) with a test policy,
the launcher, and `claude -p --model haiku` with one hook, one MCP
server and four Bash commands. From the safesh log:

| What ran | Log |
|---|---|
| The MCP server, listed | `passthrough` |
| The PreToolUse hook, listed, before each Bash command | `passthrough`, four times |
| `echo … \| tr a-z A-Z` | `run`, exit 0 |
| The agent typing the listed hook command itself | `run`, exit 0: guarded, not passed through |
| `rm` of a canary file outside the policy's folders | `refused`, exit 126; the file is intact |
| `make boxed`, a listed project command whose recipe calls `sandbox-exec` | `unguarded`, exit 0. The same recipe under an unlisted target fails with `sandbox_apply: Operation not permitted` |
| A Stop hook and the account's own `house-rules.py` hook, unlisted | `run`, exit 0, guarded |

Claude's wrapper now starts one program of its own before each command
(an `rm` shim it puts on PATH), so each agent command costs one more
guarded start, about 8 ms.

## Enabling the one-worker trial (nothing here is done)

1. Build and place the three files in a folder no command can write:

   ```sh
   cd /Volumes/Storage/worktrees/doit-safesh
   mkdir -p ~/.config/safesh && chmod 700 ~/.config/safesh
   GOWORK=off go build -ldflags "-X main.version=$(git rev-parse --short HEAD)" -o ~/.config/safesh/safesh ./cmd/safesh
   ln -s safesh ~/.config/safesh/safesh-prefix
   cp cmd/safesh/claude-safesh ~/.config/safesh/
   ```

2. Write the policy and add what the worker needs:

   ```sh
   ~/.config/safesh/safesh --default-policy > ~/.config/safesh/policy.yaml
   chmod 600 ~/.config/safesh/policy.yaml
   ```

   For a Jevons worker, under `unguarded_commands`, one entry per target
   the worker runs (the targets that use `$(SANDBOX)` fail inside the
   guard otherwise):

   ```yaml
   unguarded_commands:
     - project: ~/work/github.com/marcelocantos/jevons
       argv: [make, test-service]
       reason: the target runs under scripts/sandbox.py
     - project: ~/work/github.com/marcelocantos/jevons
       argv: [cv, -d, gate]
       reason: gate steps run under scripts/sandbox.py
   ```

   Under `passthrough`, a hook of the account the worker uses, exactly
   as its settings file has it, for example:

   ```yaml
   passthrough:
     - command: python3 ~/.claude/hooks/house-rules.py
       reason: house rules hook
   ```

   Hooks and MCP servers left off the list still run, guarded. Leave
   them off unless one fails.

3. Check it: `~/.config/safesh/safesh --check` must print `ok`, and
   `~/.config/safesh/safesh --explain` shows the policy from a folder.

4. Keep Claude's own file tools off the policy. Either add
   `Edit(//Users/marcelo/.config/safesh/**)` and
   `Write(//Users/marcelo/.config/safesh/**)` to the deny list of the
   worker account's `settings.json`, or have root own
   `~/.config/safesh` and what is in it (safesh accepts a root-owned
   policy; the owner then edits it as root).

5. Add a provider instance in T3 (Settings, or `providerInstances` in
   `~/.t3/userdata/settings.json`), beside the existing ones:

   ```json
   "claudeSafesh": {
     "driver": "claudeAgent",
     "displayName": "Claude (safesh trial)",
     "enabled": true,
     "config": {
       "binaryPath": "/Users/marcelo/.config/safesh/claude-safesh",
       "homePath": "~/.claude_canticode"
     }
   }
   ```

6. Start one worker on that instance. Tell it in its brief: commands run
   under safesh; a refusal is final; use `set -o pipefail` instead of
   `$PIPESTATUS` or `$pipestatus`.

7. Watch `~/Library/Logs/safesh/safesh.jsonl`: `refused` and `unguarded`
   lines, and exit statuses that differ from what the worker expected.

To stop the trial, disable the provider instance; nothing else was
changed. A launcher that cannot find safesh, or whose policy safesh
refuses, does not start Claude and says why (exit 126).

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
- State folders are removable whole. They hold more than caches:
  `~/.claude*/projects` (transcripts, memory), `~/.t3/userdata`,
  `~/.local/share` (the Jevons service's data), `~/.local/bin`. A stray
  removal of the home folder takes them. `never_remove` protects a path
  at the cost of the tool's own removals inside it; the default lists
  none.
- A guarded program may write the harness's own settings
  (`~/.claude*/settings.json`, `~/.t3/userdata/settings.json`) and the
  programs in `~/.local/bin`, all in state folders. That is the reach
  of a mistake, and enough for an agent that wants out.
- Programs and commands on the unguarded lists have no kernel fence, and
  a project command's recipe (the Makefile) is the project's own text.
- A pass-through command runs outside the guard, with files the guard
  may let a command rewrite.
- The interpreter's check and the program's start are two moments; a
  path can change between them. The kernel guard judges at the moment
  of use.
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
- `policyfile_test.go`: the default file, fifteen faulty files, a policy
  file a command could write, kept paths. `guard_test.go` also puts a
  kept folder under the real kernel guard.
- `cmd/safesh/main_test.go`: the entry point with stand-ins for the
  system shell and the interpreter: only the harness's start passes
  through, a faulty policy runs nothing, and neither the environment
  nor a flag chooses the policy.
- `PIPESTATUS`: accepted for the trial. `docs/safesh-pipestatus-patch.md`
  is the local note on the library change; nothing was sent upstream.
