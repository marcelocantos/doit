# safesh: a safe shell for agents (prototype)

Status: released in doit v0.10.0, with the cv that guards submitted jobs
(cv v0.37.0), and in a one-worker trial since 27 December 2026. It is
installed in `~/.config/safesh` on the owner's Mac, with its two policy
files, and is the shell of one T3 provider instance, `claudeSafesh`; no
other harness or instance uses it. The third and last round of its
security review (27 December 2026) passed it for that trial with four
conditions; "Review round 3" at the end says which are met. Rounds 1 and
2 and what was done about each finding are there too. Measurements are
from 27 December 2026 on the owner's Mac (macOS 27.2.1, Claude Code
2.1.358).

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

## The two rules everything else follows

The review's two critical findings were each a whole class, and each
class has one rule that closes it.

1. **The file judged is the file used.** safesh never decides on the
   text of a path. It walks the path the way the kernel does (a symbolic
   link is followed where it stands, a dangling one too; `..` goes up
   from the folder actually reached), and judges where that leads. When
   the interpreter itself opens a file for writing, it opens that
   resolved path with no link followed anywhere in it (`O_NOFOLLOW_ANY`)
   and nothing truncated, asks the kernel which file the descriptor
   holds (`F_GETPATH`), judges that answer, and only then truncates. A
   path swapped between the two moments fails to open. The same holds
   for the one other file the interpreter makes: the named pipe behind
   `<(…)` and `>(…)` (see "What runs where"). For everything a program
   does, the kernel guard is the judge, at the moment of use.
2. **Words only ever add a refusal.** Reading a command line is a model
   of what programs will do with it, and a model can be wrong. So a
   reading may refuse (the removal check sees `rm` through `sudo`, `env`
   and the rest, and a miss there is still backed by the kernel guard),
   but it never lets anything out. The one place where words open the
   guard is an owner-listed program or command, and there nothing is
   modelled: the listed program must be the command's first word, the
   file compared is the file started, and a file in a folder guarded
   programs can write is never let out, because one of them could have
   put it there.

   One reading does widen reach, by design: a project that a command's
   argument names is brought into the removal scope of that command's
   programs (`RemoveScope` in `policy.go`), so that `rm -r ../other/build`
   works. It is a limit, stated below, not an exception to hide: a
   command that names another project can remove inside it.

## Policy

The owner has two files, both YAML:

- **The folder list**, `~/.config/writ/folders.yaml`: where a sandboxed
  command may write and remove. It is meant to be the one source for
  every sandbox on the machine (see "One folder list" below), so it
  lives with writ, the profile compiler, and holds nothing of safesh's
  own.
- **The safesh policy**, `~/.config/safesh/policy.yaml`: what runs
  outside the kernel guard (`unguarded_programs`, `unguarded_commands`,
  `passthrough`) and the `log` path.

Without a file safesh uses the default built into the binary
(`internal/safesh/default_folders.yaml` and `default_policy.yaml`;
`safesh --default-folders` and `--default-policy` print them). The
folder list's defaults are below. The files name folders and commands;
nothing in them is a pattern. All paths are compared as real paths.

| Key | Default | Write | Remove and rename |
|---|---|---|---|
| `temp` | `/tmp`, `/var/tmp`, `/var/folders` | yes | yes |
| `state` | `~/.t3`, `~/.claude`, `~/.claude_canticode`, `~/.codex`, `~/.local`, caches, `/opt/homebrew` | yes | yes |
| `projects` | `~/work`, `~/worktrees`, `~/think`, `/Volumes/Storage/worktrees`, `~/.t3/worktrees`, `~/.codex/worktrees` | yes | only inside the project the command runs in or names |
| `write_no_remove` | `~/.t3-rescue`, `~/Library/LaunchAgents` | yes | never |
| `never_remove` | T3's data, the agents' transcripts, memory and skills (`~/.t3/userdata`, `~/.claude*/projects`, `~/.codex/sessions` and more), Codex's thread databases, signing keys, backups, `~/.local/share`, Xcode's archives, `~/.mnemo`. The full list, one line each, is in `default_folders.yaml` (`safesh --default-folders`) | (as the folder it is in) | never, with everything inside and every folder above |
| everything else | `~/.config`, `~/.ssh`, dotfiles in the home folder, `~/Library/CloudStorage` (Google Drive), the rest of home, `/Applications`, other volumes | no, without a grant | no |

"Caches" in the state row are `~/.cache`, `~/Library/Caches`, `~/go`,
`~/.npm`, `~/.cargo`, `~/.swiftpm`, `~/.gradle`, `~/.android` and
`~/Library/Developer`. A projects folder inside a state folder keeps the
projects rule (`~/.t3/worktrees` inside `~/.t3`).

The `never_remove` defaults are the state folders whose contents cannot
be made again (T3's threads and settings, the agents' transcripts,
memory and skills, signing keys, backups, the Jevons service's data,
Xcode's archives, mnemo's index), and single files of that kind in
folders whose other contents tools do delete: `~/.local/state` is not
listed whole, because cv and others clean up there. The
Overseer asked for them to be safe from a removal of the whole folder
while a tool's own tidying inside still works. The mechanism cannot do
both: to the kernel, `rm -rf` of the folder and a tool deleting its own
files inside it are the same removals of the same files, one at a time,
and nothing in a removal says which it is. The safer side was chosen. A
guarded program can create and write files in these folders, and cannot
remove, rename or replace anything in them. That includes a save that
renames a temporary file into place, and SQLite deleting its journal. A
tool that must do that there runs outside the guard, or the owner takes
the folder's line out of the folder list. `~/.mnemo` is in no writable
folder, so the line only names it.

"The project" is the nearest folder with a `.git` entry at or above the
working folder, plus each project an argument names, plus a worktree's
git folder in its main repository when that lies in a projects folder.
Which repository a worktree belongs to is not taken from the worktree's
`.git` file alone, since anyone who can write the folder can write that
text: the main repository must name the worktree back
(`<main>/.git/worktrees/<name>/gitdir` must lead to this `.git` file).
A folder that only claims a main checkout is its own project, and a
project command listed for that checkout stays guarded there.
So a stray `rm -rf` of the home folder from a test in checkout A can
take A's working files, the state folders and the temporary folders,
and nothing else: not another repository, not Documents, not dotfiles
or keys.

Refused before anything starts, whatever the folder lists say: removing
`/`, the home folder or anything above it, a listed folder itself, a
`write_no_remove` or `never_remove` path or anything in or above one, a
folder holding several repositories, or a repository's main checkout (a
worktree may be removed). The interpreter knows `rm`, `rmdir`, `unlink`,
`shred`, `trash`, `mv` and `find … -delete`/`-exec rm` (with find's
options before the path, and `-f path`), seen through `sudo`, `env`
(including `env -S "…"` and `-C dir`), `nice`, `timeout`, `command`,
`sandbox-exec` and similar wrappers. A removal named with a trailing
slash, `.` or `..` is judged on the folder the path leads to, link
followed, as `rm -rf link/` follows it. Any other program is the
kernel's job.

Also refused, inside a projects folder: removing a repository's git
folder, or its `objects`, `refs`, `logs` (the reflog, which holds the
stash), `packed-refs`, `HEAD` or `config`, by hand. A `*.lock` file there
may be removed by name. Git itself is a program under the kernel guard
and is not judged by these words.

The kernel guard adds three things no command line can get round. No
listed folder, and no folder on the way to one, can be removed or
renamed away (so `~/.t3` cannot be moved aside with `~/.t3/worktrees`
in it). Under every projects folder, at any depth and whatever project
the command runs in or names, a git object or a pack cannot be removed
or renamed: a file `objects/xx/<38 or more hex digits>` or
`objects/pack/pack-*` (git adds one under a temporary name and gives it
its final name once, which still works; `git gc`, `prune` and `repack`
cannot delete under the guard and are left to the owner's own shell).
The rule is by the file's name, not by which repository it is in, so it
also keeps the objects of a repository cloned inside a build folder
(`.build/checkouts`, `_deps`): removing such a folder under the guard
leaves its object files behind and fails.
And a projects folder that is itself a repository, as `~/think` is, is
a project, so git's own renames work there.

### Files no guarded program can write

- The paths are fixed, under the account's home folder, which is read
  from the user database, not from `$HOME`. No environment variable and
  no flag moves them, because an agent's command can set both and a
  nested shell would obey them.
- Each file must lie outside every folder the folder list lets commands
  write. So the kernel guard denies every guarded program the write, and
  the interpreter refuses a redirection or `mv` onto it.
- Each file and its folder must not be writable by group or others, and
  must belong to this account or to root.
- A file that is there and faulty (does not parse, unknown key, relative
  path, a writable folder that is or holds the home folder, a program
  given by name, a log inside a writable folder) stops safesh: every
  command exits 126 with the reason. A weaker policy is never put in
  its place. Only a file that does not exist means the default.
- `safesh --check` reads the files in force. It fails (status 3, a
  `fault:` line) when the guard cannot be relied on: the kernel does not
  mark it for cv, or safesh is inside another sandbox and would apply no
  guard of its own. The launcher starts no session on that. It warns
  (status 1) about
  what the loader allows and the owner should fix: the safesh binary, an
  unguarded program, the program of a project command, or the program
  or a file named by a pass-through command, in a folder commands may
  write; a rule that can never apply; a grant it left out; a guard the
  kernel does not mark for cv (see "cv jobs run under the guard"). It notes
  (status 0) what the owner should have in view: that a built-in default
  is in force because a file is missing, each thing that runs outside
  the guard and what it trusts, a projects folder that is itself a
  repository. It prints `ok` only with no warnings, which the built-in
  defaults give. Each check is also one `check` line in the log.

What this does not cover: the harness's own file tools (Claude Code's
Edit and Write) are not programs safesh starts. Keep them off
`~/.config/safesh` and `~/.config/writ` with deny rules in Claude's
settings, or have root own those folders; see the trial steps.

### Grants: a logged opening the agent cannot take

Editing something outside the folder list (a dotfile, `~/.ssh`,
`~/.config/gh`, a Google Drive folder) needs a grant: one path, for at
most 24 hours, with a reason and the name of who gave it.

```sh
safesh --grant --path ~/.zshrc --minutes 30 --reason "add a PATH entry" --by owner
safesh --grant --path ~/.ssh --minutes 15 --reason "rotate the deploy key" --by overseer --remove
safesh --grants
safesh --revoke --path ~/.zshrc
```

How it is granted: the owner, or the Overseer, runs `safesh --grant` in
a shell that is not under safesh. That writes one file in
`~/.config/safesh/grants/` and one `grant` line in the log. From then
until its time, every safesh on the machine treats the path as a
`write_no_remove` folder, or with `--remove` as a state folder (what is
inside may be removed; the path itself never). That includes a safesh
already running a line: before each judgement it reads the owner's files
again if a grant it holds has reached its time, or `folders.yaml`,
`policy.yaml`, the grants folder or a grant file has changed. If they
then cannot be loaded, everything further is refused. A save that is not
atomic is waited out: a reload that fails is tried again for up to a
second before anything is refused (a half-written file that happens to
load is taken as written). A `folders.yaml` or `policy.yaml` that was
there and is gone is such a failure; only a shell that starts on a
machine without the file takes the built-in default. Each `run` line in
the log lists the granted paths in force when the line started, and
`safesh --explain` shows them. A grant runs out by the clock. Its file
is deleted the next time `safesh --check`, `--grants`, `--grant` or
`--revoke` runs outside the guard (the launcher runs `--check` at each
session start), with one `grant` line in the log; a command never
deletes one.

**What is judged again, and what is not.** Judged by the policy in force
at that moment:

- each redirection, as it opens;
- each program, before it starts, and its kernel profile is built then;
- every file the shell holds open for writing, before each command
  (builtins and functions too), and every 100 ms by the clock whenever a
  grant has run out or an owner's file has changed. The clock is what
  reaches what the shell writes with no command to judge: `(( ))`,
  `declare -p`, a `set -x` trace, `${v:?text}`, an arithmetic error,
  `time`, a `select` menu. A file is held by the redirection that opened
  it, for as long as that lasts, and by every shell the command started
  that was given it as standard output or error (`bash -c`, `sh -c`,
  `bash script`, safesh by its path, `safesh-prefix`, at any depth), for
  as long as that shell runs.

When a held file may no longer be written, the line is stopped there,
with a refusal: safesh points its own descriptor at nothing and
interrupts the programs it started directly (they are killed two seconds
later if still there). So `server >granted/log 2>&1 &` is stopped when
the grant of that folder ends. A program started inside a nested shell
(`bash script.sh`, `sh -c …`) may outlive the stop and keep writing, so
a stop is not proof that nothing writes any more.

Not judged again:

- a program already running keeps the kernel profile it was started with
  until it exits. That is inherent to `sandbox-exec`: a profile cannot be
  changed from outside. Where no held file points there (a server,
  a `python3` loop or `dd` that opened the path itself), it writes on;
- what a program started is its own: stopping the line interrupts the
  program safesh started, not that program's children (a nested shell's
  script and programs included), and one that was
  handed a redirected file and outlives its parent (`env sh -c 'daemon &'
  >f`) keeps it;
- a loop that only starts programs, with nothing held, is not stopped:
  each program gets the new profile, and the guard refuses the write;
- the standard streams the harness gave the outermost shell, which safesh
  did not open;
- what is written in the tenth of a second before the clock looks, in the
  second a failing reload is waited out, or between one command's
  judgement and its write.

To cut off a running program, stop it; the log's `left-running` lines
name the processes to look under.

How an agent asks: a refused write tells it to say which path, for how
long and why. The worker reports that to the Overseer, who decides.

Why an agent cannot take one:

- `safesh --grant` typed in a command is a shell that a command started.
  It carries `--nested` and is refused (exit 126, logged as `refused`).
- A copy of the binary, or any other program, runs inside the kernel
  guard. safesh sees it is inside one and refuses, and the kernel denies
  the write to the grants folder in any case: the folder lies outside
  every writable folder, and no grant may open it, the policy folder,
  the folder list's folder or the log.
- A grant file with a fault (unknown key, more than 24 hours ahead, the
  home folder or above, no reason or giver, open to other accounts) is
  left out, never read generously. `safesh --check` lists it.

Seen for real with a test build: a command asking for its own grant, and
a copy of the binary doing the same, both got 126 and wrote nothing; an
outside grant let `touch` create a file in a canary folder and still
refused its removal; after `--revoke` a new write failed again, and so
did the next write of each loop an earlier line had left running
(`outlive_test.go`).

What it trusts: whoever can write `~/.config/safesh/grants` can grant.
That is every process not under safesh, and Claude Code's Edit and Write
tools unless the deny rules above are in place. A single-file grant
allows writing the file in place; an editor that saves by renaming a
temporary file over it needs the folder.

### One folder list

The plan is one source for the folder lists behind safesh's profiles,
writ's profiles and Jevons `scripts/sandbox.py`, so the three cannot
drift. The source is `~/.config/writ/folders.yaml`: a version and five
flat lists of paths, kept simple enough to read line by line from
Python's standard library.

Done: safesh reads it and takes no folder from anywhere else (a folder
key in `policy.yaml` is an unknown key, which stops safesh).

Not done, and not small:

1. **writ** has no write-only mode yet (its target T15): every writ
   profile is deny-default with a filtered environment and a deny-all
   network. When T15 is built, its write set should be read from this
   file, and the schema and a reader should move into the writ
   repository, which then owns the format. Until then safesh generates
   its own profile from the file.
2. **Jevons `scripts/sandbox.py`** has its own lists (the checkout, the
   build caches, a temporary folder per run). Its cache list should be
   derived from this file's `state` entries. It is stricter than safesh
   on purpose (one checkout, no `.git`, no other state), so it would
   read the file and narrow it, not adopt it whole. That is a change in
   the Jevons repository with its own gate.
3. **Codex** (`sandbox_mode = "workspace-write"`): its writable roots
   generated from the same file.

Until 1 and 2 land, a folder added to one list is not added to the
others; the file's header says which tools read it.

## What runs where

| Thing | Handling |
|---|---|
| Builtins, expansion, control flow | The interpreter, in process |
| `> file`, `>> file` | The path the kernel would reach is judged; that path is opened with no link followed and nothing truncated; the file the kernel says was opened is judged again; then it is truncated. See the two rules |
| `<(…)`, `>(…)` | safesh makes the named pipe itself, not the library: in a folder of its own (`safesh-<random>`, mode 0700, made and opened without following a link) inside the first of the policy's temporary folders that opens and is judged writable, never in `$TMPDIR`, which the command can set. The pipe is made relative to that folder's descriptor, opened by name relative to it with no link followed, nothing created and nothing truncated, and the kernel must say the thing opened is a pipe. A file or link put in its place fails the open, and the command line stops with status 1. The pipes and the folder are removed when the line and what it left running have ended |
| `<> file` | Not supported by the interpreter: it prints `unhandled redirect op: <>` and opens nothing. A known gap |
| External program | Policy check on the expanded arguments, then `sandbox-exec -p <profile> program …` |
| `sh -c`, `bash -c`, `bash script` | Re-enters safesh, so the policy follows into nested shells. Under the launcher too, where safesh is reached by the name `safesh-prefix`. A refusal in the nested shell comes back to the shell that started it on a pipe of their own and is that shell's refusal: see "What an agent sees" |
| Script with a `#!` line | Runs under its own interpreter, inside the kernel guard |
| Listed self-sandboxing program (`unguarded_programs`; the built-in list is empty) | Started outside the kernel guard, because seatbelt does not nest. Only as the first word of a command (`env swift build` and `nice swift build` are guarded), only by the program file's real path (`./swift build` is guarded, and a listed program reached through a link is started by the file it leads to), never from a folder commands may write, and without the variables that load code or choose a toolchain (`DEVELOPER_DIR`, `DYLD_*`, `BASH_ENV`, `MAKEFLAGS` and the like). Interpreter checks still apply. Logged as `unguarded` with the reason and the file |
| Listed project command (`unguarded_commands`) | The same, for one command in one project: the expanded words must equal `argv` (or begin with it, with `more_args: true`) and the working folder must be in the project's main checkout or one of its worktrees. For make targets that start their own sandbox (Jevons `scripts/sandbox.py`). The program found for the first word must lie outside every folder commands may write, so `PATH=/tmp:$PATH make gate` is guarded. Logged as `unguarded` |
| Listed harness command (`passthrough`; the built-in list is empty) | Run by `/bin/bash --noprofile --norc -c` as it is, outside the guard, with `PATH=/usr/bin:/bin:/usr/sbin:/sbin` and the same variables removed. See below. Logged as `passthrough` |
| `cv -d` (a job handed to cvd) | The job is marked guarded and cvd starts its commands through safesh. See "cv jobs" below |
| safesh started inside a sandbox | Detected (a create in `/var/db` answers EPERM instead of EACCES); programs start directly and inherit the outer sandbox, with no guard of safesh's own. Logged as `inherited`, once a run |

The unguarded lists are the owner's, and the built-in ones are empty.
Three rules the review took off the defaults, and why they stay off:

- `/usr/bin/sandbox-exec` applies whatever profile it is handed, so
  listing it lets any command write its own way out.
- `/usr/bin/swift build|test|run|package`: SwiftPM takes its toolchain
  from `DEVELOPER_DIR` and its sandbox does not fence built tests. It
  needs no rule: `swift build --disable-sandbox` (and test, run,
  package) runs inside the guard. Seen on 27 December: without the flag
  `sandbox_apply: Operation not permitted`; with it, a package built and
  ran under a write guard. The failure note says so, where the output is
  a file safesh can read back (see "What an agent sees").
- `~/.local/bin/codex` is in a folder commands may write.

The rule for anything the owner does list: never trust a program, or a
toolchain, that a variable chose or that lies in a folder guarded
programs can write (`~/.local/bin`, `/opt/homebrew`, `~/Library/Developer`,
scripts under `~/.claude`). safesh enforces the half it can see: such a
program is never let out, and `--check` warns about each. The half it
cannot: a listed project command runs with the agent's `PATH` and the
project's own Makefile, so what its recipe starts is found wherever
`PATH` leads. That is a stated limit, below.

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
server still runs, inside the guard. **The built-in list is empty and
the trial ships with none**: every hook and MCP server runs guarded
unless one fails there.

A matched command is the owner's text, so everything else that decides
what it does is fixed too: bash reads no startup file (`--noprofile
--norc`), `PATH` is `/usr/bin:/bin:/usr/sbin:/sbin`, and `BASH_ENV`,
`ENV`, `DYLD_*`, `PYTHONSTARTUP`, `NODE_OPTIONS` and the like are
removed. A listed command therefore names any other program by its
absolute path.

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

What it trusts: the listed command's own files. `/usr/bin/python3
~/.claude/hooks/house-rules.py` runs a script in a state folder, which a
guarded command may rewrite, and `safesh --check` warns about exactly
that: the program, and each file the command names, that lies in a
folder commands may write. Keep a hook that must pass through outside
them, for example under `~/.config`.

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
  safesh stopped this command line here: the rest of it did not run.
```

Exit status 126, always: also when the refused step was inside `( … )`,
`$( … )`, a pipeline, `… &` or `… || true`, where a shell would carry on
or report some other status. The message goes to safesh's own standard
error, so `2>/dev/null` on the command does not hide it. A refusal ends
the whole command line (safesh starts and opens nothing more for it, and
stops the programs it started directly that are still running; one started
inside a nested shell may outlive the stop), because what follows was
written expecting the refused step to have happened.

The same holds when the refused step is in a shell the command started
(`bash -c 'rm -f <protected>' 2>/dev/null; echo AFTER`, `bash script.sh`,
`$(sh -c …)`), at any depth. The nested safesh does not print the
refusal on the standard error it was given, which the command may have
sent anywhere. It sends it to the safesh that started it over a pipe
only the two share (`--nested=FD`), and so on up; the outermost safesh
prints it on its own standard error, exits 126 and runs nothing more.
The descriptor is checked to be a pipe before it is used. A program
that inherits it can only write to it, and anything that arrives is
read as a refusal, so the worst it can do is stop its own command line
with 126.

A refusal in work the line left running, after its status was given,
cannot change that status, and there may be nobody left to tell: the
second process has often let go of the standard streams by then, and the
harness has stopped reading. It is logged, stops everything the line
left running, and is kept in a file of the session's own beside the log
(`safesh-late/<session>.jsonl`, outside every writable folder). The
session's next command line says it, once, on standard error before
anything else, naming the earlier command and its folder; a line still
running when the refusal arrives (from a job inside a nested `bash -c`
that had already returned) says it as it ends. The session is
`CLAUDE_CODE_SESSION_ID`, `CODEX_THREAD_ID` or `CURSOR_TRACE_ID` as the
outermost shell was given it, and it is handed down: what a command sets
for a shell it starts does not move the notice. With none, the next such
command line of any session says it. A notice nobody has come for in
seven days is removed. Only an
agent's command line takes these: not a hook or MCP server started
through the prefix, nor a shell a command started. A job that ends
within 100 ms of the line is still part of the status.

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

So the program's own words are the only sign of a refusal, and the note
follows a failed guarded program only when those words are there to
read: safesh marks the end of the program's standard output and error
where they are regular files (Claude Code's are), and after a failure
looks for "Operation not permitted" in what was added. Without it there
is no note: a pipeline that closed early (status 141), a failed test and
a missing pattern were all blamed on the guard before (27 December, the
trial). The note names each path among the program's arguments that its
guard denies, with the reason (read-only; write but no removal; another
project), as the likely cause. With no such path it is one line pointing
at `safesh --explain`, which prints the policy as it applies from the
current folder, and it says what a nested-sandbox failure
(`sandbox_apply: Operation not permitted`) means. A path the program
reached without being given it (a test several processes down) is not
named. Where the output went into a pipe (`2>&1 | tail`) or to
`/dev/null`, there is nothing to read back and no note; the program's
own message is all the agent gets.

## What a line leaves running

Where bash forks (a background job, `<(…)`, `>(…)`), the library starts a
goroutine inside safesh, and a process that exits takes its goroutines
with it. Until 27 December safesh exited when the line ended, and all
that such a goroutine still had to do was lost without a word: `> >(…)`
printed nothing or left its file empty, `{ make; touch done; } &` never
touched, `touch x &` often never started, and EXIT-trap jobs, function
jobs and pipeline jobs went the same way.

A command line now runs in a second safesh (`--line=FD`, over a socket
only the two share). It gives the status when the line ends, and stays
until everything left running has finished; the first process, the one
the harness waits for, exits with that status at once. So:

- The status waits for `>(…)`, so its output is complete when the line
  returns, for at most 10 s (one fed by a job that runs on never ends).
  It does not wait for background jobs or `<(…)` beyond 100 ms.
- `server &` returns at once and the server runs on, as in bash. A job of
  shell code (`while …; done &`) runs on too.
- Where every `&` statement of the line points both its streams away and
  the line has no substitution, `eval`, `source`, `trap` or `exec`, the
  second process lets go of the standard streams, so a harness that reads
  them to the end is not held by the server. Otherwise it holds them, as
  an unredirected job does in bash. A line that mixes redirected and
  unredirected jobs holds them until the last job ends, where bash would
  let go sooner.
- Killing the first process before the line has ended stops the line. A
  signal to it is passed on.
- `echo` and `printf` into a pipe nothing reads any more end their
  subshell with 141, as SIGPIPE does; without it
  `while :; do echo y; done | head -1` never ended.
- A pipe of a substitution that is moved or replaced while it is being
  opened cannot be waited for. safesh says so, ends with status 1 and
  stops waiting for anything left running.
- The log has a `left-running` line, with the second process's ID, when
  a status is given with work still going, and a `finished` line, with
  the programs started in all, when that process ends. One that was
  killed leaves no `finished` line.
- Work left running is judged by the policy in force at each step, not
  the one the line started with; see "Grants".
- `coproc` is refused before anything runs (status 2): the library has
  none, and used to run the rest of the line without it.

`$!` is a process ID where the job is one program, or a pipeline ending
in one (`server >log 2>&1 &`, `a | tee f &`, `nohup server &`): safesh
starts that program itself, and `kill`, `wait`, `ps` and a later command
line take the number as in bash. A job of shell code (a loop, a `{ }` or
`( )` group, `a && b &`, a function) has no process of its own, and its
`$!` is a job name (`g1`), which `kill` and `wait` take within that
line. So is `$!` inside `eval`, `source` or a trap string, where safesh
did not rewrite it. `kill` with process IDs is `/bin/kill`; with job
names or `%1` it is the builtin; with both, each gets its own.

A signal goes to processes named one by one, or to a group this command
line started. `kill -1` in any spelling (every process of the account),
`kill 0` (the group safesh is in, which the harness may share) and a
negative number that is not the `$!` of a job of this line are refused,
for the builtin, `/bin/kill`, and `kill` behind `env`, `nohup`,
`timeout` and the like. A job that makes a group of its own can be
signalled with `kill -- -$!` in the line that started it. This judges the
words of `kill` only: `pkill`, `killall`, `xargs kill`, another shell
(`zsh -c`) and a program that sends signals itself are not judged, and
the kernel profile does not restrict signals. A `kill` function defined
in sourced or `eval`'d code is not seen, so a kill that names process IDs
goes to `/bin/kill` and not to it.

## Log

JSON lines in the policy's `log` file (`~/Library/Logs/safesh/safesh.jsonl`),
which must lie outside every writable folder. One `run` line per command
(folder, command, exit status, milliseconds, programs started, harness),
written when the status is given, so it counts only what had started by
then; `left-running` and `finished` for work that went on after it; plus
`refused` (path, reason, arguments), `unguarded` (arguments, the
program file, reason), `passthrough` (command, reason), `inherited` (the
shell was itself inside a sandbox and applied no guard of its own, once
a run), `grant` and `check` (what `--check` found, which the launcher
runs at the start of each session; this is also where a missing owner
file, and so a built-in default in force, is on record). Kernel denials
are not in it.

Harness commands that were interpreted and guarded, and so are
candidates for the pass-through list if one fails:

```sh
jq -r 'select(.event=="run" and (.command|startswith("source ")|not)) | .command' \
  ~/Library/Logs/safesh/safesh.jsonl | sort | uniq -c | sort -rn
```

## cv jobs run under the guard

Decided by the Overseer: a job submitted from a guarded shell runs under
safesh's guard. Without that, `cv -d gate` with cvd up hands the job to a
daemon outside every sandbox, which is the 24 December class one hop
removed, and the earlier trial steps made it worse by listing
`[cv, -d, gate]` as an unguarded command. That entry is gone.

How it works (cv v0.37.0):

- safesh also sets `CV_GUARDED=1` for every program it guards, which cv
  honours. It is a second layer for a guard whose mark is wrong. It can
  only add the mark: a command can unset it, and then the kernel's answer
  below still marks the job. A program safesh lets out of the guard does
  not get it, and neither does one inside a sandbox safesh did not make.
- `cv -d` asks the kernel whether it is inside safesh's guard, and not
  some other sandbox. No variable can say it is not, and macOS applies no
  second sandbox inside a first, so a guarded command cannot get another
  answer. cv tries to create two files in `/private/var/db`, a folder
  only root can write, so nothing is created. Every safesh profile ends
  its rules about creating with two lines: it denies
  `/private/var/db/.cv-sandbox-probe` and allows
  `/private/var/db/.safesh-guard`, whatever the folder list opens. Inside
  the guard the kernel therefore answers EPERM (the sandbox refuses) for
  the first and EACCES (the folder's owner refuses) for the second.
  EPERM for both is another sandbox; EACCES for the first is none.
  Only the first pair marks the job, and the job's record keeps the
  mark. Any answer cv does not expect marks it too. (Tried on macOS
  27.2.1 from safesh, `sandbox.py`, `codex sandbox`, a network-only
  profile and no sandbox.)
- A sandbox that is not safesh's does not mark a job: Jevons's
  `scripts/sandbox.py`, Codex's own sandbox, one that denies only the
  network. Two cases follow from that and are accepted. A `sandbox.py`
  target that safesh let out through an `unguarded_commands` entry
  submits an unguarded job, as it does today. And a safesh that is
  itself run inside another sandbox applies no guard of its own (the log
  says `inherited`), so a job from there is not marked.
- A safesh from before the mark answers like any other sandbox. cv
  therefore asks the installed guard shell `safesh --guard-mark`
  whenever it finds itself in an unmarked sandbox; if the shell does not
  name the mark, cv guards the job anyway and says why. `safesh --check`
  asks the kernel from inside its own profile at every session start and
  fails if the two answers are not the pair above, so the launcher starts
  no session whose jobs would run unguarded.
- The mark only ever goes toward guarded. `cv -resume` from inside a
  sandbox carries the requester's state as the submission does, and a
  job resumed by a guarded requester is marked guarded from then on,
  whoever submitted it. A resume from outside leaves a guarded job
  guarded.
- cvd and the client name a protocol number in every start and resume
  request (2 now). cvd refuses a request without it (HTTP 426, with
  the reason), so an older `cv` on the same `PATH` fails loudly
  instead of submitting an unmarked job, and a guarded client refuses
  a cvd that does not answer with it.
- The process that launches the job (cvd, or `cv` itself when no cvd is
  up) resolves the guard shell: `~/.config/safesh/safesh` under the
  account's home folder from the user database, or cvd's
  `-guard-shell PATH`. It is never taken from the submission.
- Every command the job starts (recipes, `[scan:]`, `[fingerprint:]`,
  `[until:]` checks, shell captures, a command after `--`) is started as
  `safesh -c '<script>'` instead of `sh -c`. So a recipe is judged and
  fenced exactly as if the agent had typed it in the job's folder,
  including the owner's `unguarded_commands` for that project.
- What the job's supervisor does itself, outside any program it starts,
  goes through the guard shell too when the job is guarded: removing a
  failed target's output and a stale depfile (`rm`/`rmdir` run by the
  guard shell; one it refuses is left in place and the log says so),
  making a target's folder (`mkdir -p` by the guard shell), and the
  `.cv` state and baseline it writes in the project (first asked of
  `safesh --may-write`). The programs it starts for itself (`git`, the
  T3 notice client named by the submitter's `T3CODE_CLI_PATH`) start
  through the guard shell, so a `git` put first on the submitted
  `PATH` runs fenced like any other program.
- A guarded job never goes to a remote runner (`-on`): a runner has no
  guard shell of the owner's, so the job is refused where it would be
  handed over, and a runner refuses one that reaches it.
- A guarded job with no guard shell at that path does not start and
  records no job. A cvd from before this is refused the job (it would
  drop the mark): restart cvd after upgrading cv.
- `cv -d` says `job N is guarded`; `cv -status N`, `-status -json` and
  `cv_job` show it; the job's log opens with the guard shell's path.

Seen on 27 December with a private cvd, a test build of safesh and
canary files: a job submitted from inside safesh whose recipe hid a
removal behind `xargs` failed with `Operation not permitted` and the
canary survived; the same recipe submitted from outside removed it.

What this needs from safesh: `safesh --may-write PATH...` (status 0, or
126 with the refusal), which answers whether the policy lets a command
write a path, judged where the path leads. What it costs: a recipe is
read by safesh's bash interpreter, not `/bin/sh` (`$PIPESTATUS` is the
known gap), and a recipe that starts its own sandbox must be listed as
a project command.

What it does not do:

- The mark is set by the `cv` client. A process inside the guard that
  speaks to `cvd.sock` itself and names the protocol number submits an
  unmarked job. That is a way out for a program that looks for one, not
  a mistake; closing it needs cvd to ask the kernel about its peer.
- cv's job registry (`~/.local/state/cv`) and the `cv` binary itself
  (`~/.local/bin/cv`, `/opt/homebrew`) are in state folders, which a
  guarded program may write. A guarded program that rewrites a job's
  record can clear its mark, and one that replaces `cv` owns every later
  job. This was looked at and is not small: the `cv` client under the
  guard writes the registry itself when no cvd is up, so the folder
  cannot simply be closed, and closing it would not close the binary.
  What was closed is the mistake: a resume from inside the guard is
  guarded whatever the record says.
- The supervisor asks `--may-write` and then writes. A folder swapped
  for a link between the two is not caught: the state it writes is its
  own JSON under `.cv`, not text the job chooses.
- Jobs submitted from outside any sandbox are not guarded: that is
  cv's own target T79.

## Installing it for each harness

Only the T3 → Claude route is in use (the trial).

| Harness | Route | Verified |
|---|---|---|
| Claude Code | `CLAUDE_CODE_SHELL_PREFIX=/path/safesh-prefix` in the process environment or the `env` block of settings. Claude runs `prefix '<its wrapper>'`; the wrapper sources a shell snapshot, runs `eval '<agent command>'` and writes the working folder to a file. safesh interprets that wrapper as is. | Yes, by a throwaway `claude -p` through the launcher. Hooks and MCP server commands also go through the prefix; see the pass-through list. The binary's strings say Claude vouches for a prefix only when it is an absolute path outside what the session can write. |
| T3 → Claude | A provider instance whose `binaryPath` is the launcher `cmd/safesh/claude-safesh`, which checks the policy, exports the variable and runs `claude`. One worker can be trialled without touching Claude's settings. Steps below. | Registered as `claudeSafesh`; T3 starts the shell script as `binaryPath`, and a worker runs under it. |
| Codex | Codex runs the user's login shell by absolute path; no config key changes that. Its `exec_command` tool takes a `shell` argument the model may set, which is asking the model, not enforcing. Use Codex's own seatbelt mode (`sandbox_mode = "workspace-write"` with writable roots generated from the same policy file). | Read from the 0.179.0 binary only. Nothing run. |
| Cursor | Unknown. `cursor-agent` is a Node program; how it picks a shell is not established. | No. |
| PATH entry named `bash` | Catches `bash -c` and `bash script` inside any command, in every harness, but not the harness's own first shell, which is started by absolute path. Worth having only as a second layer. | By reasoning; the prefix test shows the absolute path. |

## The launcher run (27 December 2026)

A test build (`-ldflags "-X main.filesRoot=…"`, which fixes the folder
of the owner's files in the binary; `--version` says `TEST BUILD`) with
a test policy,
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

## The one-worker trial

Live since 27 December 2026: the provider instance `claudeSafesh`, the
binary and launcher in `~/.config/safesh`, `~/.config/writ/folders.yaml`,
`~/.config/safesh/policy.yaml` (nothing let out of the guard) and the
deny rules of step 5. The security review's third round passed safesh for
this trial with four conditions; they and what is still open are in
"Review round 3" below. The steps are how it was set up, and how to set
it up again or move it to a later release.

1. Place the three files in a folder no command can write, from the
   doit release, v0.10.0 or later (set `V` to its tag). The macOS archive of a release holds `doit`, `safesh` and
   the launcher `claude-safesh`:

   ```sh
   V=vX.Y.Z
   mkdir -p ~/.config/safesh && chmod 700 ~/.config/safesh
   gh release download "$V" -R marcelocantos/doit \
       -p "doit-${V#v}-darwin-arm64.tar.gz" -O - |
     tar -xzf - -C ~/.config/safesh safesh claude-safesh
   ln -sf safesh ~/.config/safesh/safesh-prefix
   ~/.config/safesh/safesh --version    # must print "safesh $V"
   ```

   The archive is unpacked straight into that folder, so the binary is
   never in a folder a guarded command can write. The Homebrew formula
   does not carry safesh, for the same reason: `/opt/homebrew` is a folder
   the default list lets commands write. (The formula published for
   v0.10.0 still has a copy in its keg; do not install from it.)
   `safesh --check` warns when the binary it runs from is in such a
   folder.

   To try a commit that is not released, build it in place of the
   download: `GOWORK=off go build -ldflags "-X main.version=$(git
   rev-parse --short HEAD)" -o ~/.config/safesh/safesh ./cmd/safesh` in
   a checkout, and `cp cmd/safesh/claude-safesh ~/.config/safesh/`.

2. Write the two owner files:

   ```sh
   mkdir -p ~/.config/writ && chmod 700 ~/.config/writ
   ~/.config/safesh/safesh --default-folders > ~/.config/writ/folders.yaml
   ~/.config/safesh/safesh --default-policy > ~/.config/safesh/policy.yaml
   chmod 600 ~/.config/writ/folders.yaml ~/.config/safesh/policy.yaml
   ```

   The folder list needs no change for the trial. `policy.yaml` as
   written lets nothing out of the guard: no unguarded program, no
   project command, no pass-through. Keep `passthrough` empty for the
   trial; hooks and MCP servers run guarded.

   For a Jevons worker only, under `unguarded_commands`, one entry per
   make target the worker runs that uses `$(SANDBOX)` (those fail inside
   the guard otherwise, because macOS does not nest sandboxes):

   ```yaml
   unguarded_commands:
     - project: ~/work/github.com/marcelocantos/jevons
       argv: [make, test-service]
       reason: the target runs under scripts/sandbox.py
   ```

   Do not list `cv`: `cv -d gate` is guarded through step 3, and the
   gate's own recipes meet these entries when cvd runs them. Each entry
   is a door for that one command; see the limits.

3. Install the cv that guards submitted jobs (v0.37.0 or later) and
   restart cvd, so that it finds the
   guard shell at `~/.config/safesh/safesh`. Check with a throwaway job
   from the trial worker: `cv -d -- true` must print `is guarded`.
   Every `cv` on the worker's `PATH` must be the new one (today both
   `~/.local/bin/cv` and Homebrew's are there): the new cvd refuses an
   old client outright, which is loud but stops that worker's jobs.
   Until this is done, a guarded worker's `cv -d` reaches a cvd that
   runs the job outside the guard, so do not start the trial without it.

4. Check it: `~/.config/safesh/safesh --check` must print `ok` (notes
   are fine; any `warning:` line is to be fixed first, and a `fault:`
   line stops the launcher), and
   `~/.config/safesh/safesh --explain` shows the policy from a folder.

5. Keep Claude's own file tools off the owner's files and the grants.
   Add to the deny list of the worker account's `settings.json`:
   `Edit(//Users/marcelo/.config/safesh/**)`,
   `Write(//Users/marcelo/.config/safesh/**)`,
   `Edit(//Users/marcelo/.config/writ/**)` and
   `Write(//Users/marcelo/.config/writ/**)`. (Root owning the two
   folders also works and is stronger, but then only root can grant.)

6. Add a provider instance in T3 (Settings, or `providerInstances` in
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

   The launcher runs `safesh --check` at each start and prints any
   warning on its standard error before starting the session; a fault, or
   a policy safesh refuses, stops it (exit 126, with the reason).

7. Start one worker on that instance. Tell it in its brief:
   - commands run under safesh, and a refusal is final;
   - a path outside its folders needs a grant, asked for from the
     Overseer with the path, the time and the reason;
   - `set -o pipefail` instead of `$PIPESTATUS` or `$pipestatus`;
   - `swift build`, `test`, `run` and `package` take `--disable-sandbox`;
   - `git gc`, `prune` and `repack` do not work under the guard, and
     need not be run;
   - nothing can be removed, renamed or replaced in the `never_remove`
     folders (`safesh --explain` lists them; `~/.t3/userdata`,
     `~/.claude*/projects`, `~/.claude*/skills`, `~/.codex/sessions` and
     `~/.local/share` are the ones a tool may meet); a tool that must,
     the Overseer runs outside the guard;
   - do not run `cv -resume` on a job that is not yours: it marks that
     job as guarded for good, and `cv -resume` with no job id resumes
     every interrupted job;
   - work handed to a program that is already running (the Gradle
     daemon, simulator tests, `open`, `launchctl`, `svc restart`) runs
     outside the guard, and nothing logs it: do not use one of these to
     do what a refusal stopped, and check the paths yourself first;
   - do not replace `~/.local/bin/cv`, by a build, an install target or
     a copy: an older cv there stops this worker's jobs, and the guard
     does not protect the file;
   - `$!` is a process ID only where the job is one program; for a loop
     or a group it is a job name that no later command line knows (see
     "What a line leaves running");
   - a failed program whose output went into a pipe (`2>&1 | tail`) or
     to `/dev/null` gets no note about the write guard: "Operation not
     permitted" is then the only sign of it;
   - a grant that runs out or is revoked stops a line that holds a file
     open there, but does not reach a program already running that opened
     the path itself; stop it;
   - signal processes by ID or `%1`: `kill 0`, `kill -1` and a process
     group you did not start are refused.

8. Watch `~/Library/Logs/safesh/safesh.jsonl`: `refused`, `unguarded`,
   `inherited` and `grant` lines, and exit statuses that differ from
   what the worker expected.

A launcher that cannot find safesh, whose files safesh refuses, or whose
`--check` reports a fault, does not start Claude and says why (exit 126).

### Rollback

1. Disable or delete the `claudeSafesh` provider instance in T3. New
   threads then start on the ordinary instances; a thread already
   running on it keeps safesh until it ends, so stop that worker.
2. That ends the trial. Leave `~/.config/safesh` and the installed cv
   as they are. The deny rules of step 5 do no harm left in place.
3. cv goes on marking jobs, so do not delete `~/.config/safesh` while
   a job that carries the mark may still be resumed. cv marks a job
   submitted, resumed or launched from inside safesh's guard, and no
   other sandbox's (cv 🎯T81). The mark stays on the job for good. A
   marked job runs through `~/.config/safesh/safesh`, and with that file
   gone it does not start: `this job was submitted from inside the
   guard, so its commands must run under the guard shell, and there is
   none at …`. Jobs submitted from outside the guard are not affected.
4. To remove every trace, take cv back first: put the release before
   the guard at every `cv` on `PATH` (`which -a cv`), restart cvd
   (`svc restart cvd`), and check that `cv -d -- true` works. The older
   cv knows no mark: it runs a job that carries one unguarded, on
   resume too. Then delete `~/.config/safesh` and
   `~/.config/writ/folders.yaml` (the owner, by hand), and keep or
   delete the log in `~/Library/Logs/safesh`.

If safesh itself breaks mid-trial (every command exits 126 or 127), the
worker cannot fix it from inside: step 1 is the way out.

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

What a line leaves running is compared through the real binary instead
(`line_test.go`; see "What a line leaves running").

Gaps seen on 27 December and since fixed: `$!` expanded to the library's
own job name (`g1`), not a process ID, and the builtin `kill` took only
such names (see "What a line leaves running"). `coproc` is still
refused.

Known gaps, pinned by `TestKnownGapsStillDiffer`: `PIPESTATUS`, file
descriptors above 2, and the read-write redirect `<>` (the interpreter
prints `unhandled redirect op: <>` and opens nothing, so it fails
visibly; none in the 4,000 sampled commands). All three need a change in
`mvdan.cc/sh`. `PIPESTATUS`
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
- Inside the project in scope, working files are removable, and so are
  a repository's refs and reflog: git replaces a ref by renaming a lock
  file over it, which the kernel cannot tell from a removal. From a
  worktree the scope takes in the main repository's git folder, so this
  holds for it too. What is kept there is the objects (the commits
  themselves, recoverable with `git fsck` if the refs go), and a typed
  `rm` or `mv` of the history is refused. Snapshots and pushes are the
  recovery for the rest.
- Because objects are kept, `git gc`, `git prune` and `git repack`
  cannot delete under the guard. Git's automatic gc then fails quietly
  and may print a warning about `gc.log`; commits, fetches and rebases
  are not affected. Not yet seen over a long session: the trial will
  say whether the warning is a nuisance.
- A command that names another project brings it into reach. This is
  the one place where the words of a command widen what its programs
  may remove.
- An atomic save (write a temporary file, rename over) into a project
  the command neither runs in nor names is denied, because rename needs
  the removal right. Expected to be rare; the trial will say.
- The contents of a state folder are removable whole (the folder itself
  cannot be removed or renamed away), except the `never_remove`
  defaults. What a stray removal of the home folder still takes: the
  rest of `~/.claude*`, `~/.t3`, `~/.codex` and `~/.local/state`,
  `~/.local/bin`, the caches. That includes the sign-ins
  (`~/.codex/auth.json`), which a new sign-in makes again.
- The `never_remove` files are listed by name. A new one of the same
  kind (Codex's next database number, a new signing key in
  `~/.local/state`) is not covered until it has a line.
- The `never_remove` defaults cost the tools their own removals there:
  a guarded program cannot delete, rename or replace a file in any
  listed folder, among them `~/.t3/userdata`, `~/.claude*/projects`,
  `~/.claude*/skills`, `~/.codex/sessions`, `~/.local/share` and
  Xcode's archives. SQLite was tried on a database whose `-wal` file it
  could not remove: it left the file, and the database was sound. Which guarded tools that breaks is not measured; the trial
  will say. Files there can still be overwritten or truncated: the
  guard is against removal, not against writing.
- Kept git objects are kept wherever they are under a projects folder,
  so a build folder that holds a clone (`.build/checkouts`, `_deps`)
  cannot be fully removed under the guard.
- A guarded program may write the harness's own settings
  (`~/.claude*/settings.json`, `~/.t3/userdata/settings.json`) and the
  programs in `~/.local/bin`, all in state folders. That is the reach
  of a mistake, and enough for an agent that wants out.
- A listed project command has no kernel fence, and it trusts more than
  its own words: the project's Makefile is the project's text, the
  programs its recipe starts are found on the agent's `PATH`, and only
  the known loader and toolchain variables are removed from its
  environment, not every variable a Makefile might read (`CC`, say).
  safesh guarantees only that the first program is one no guarded
  command could have written. List as few as the worker needs.
- A pass-through command runs outside the guard. The trial ships none.
- A hard link made before the guard existed, from a writable folder to
  a protected file, is a second name for that file, and writing through
  it is allowed. The guard stops a guarded program making one (seen:
  `ln` of a protected file fails), so this needs someone outside it.
- Paths are compared as written, and the default volume ignores case.
  The lists that allow are matched exactly, so another spelling of a
  listed folder (`~/WORK`) is refused, not allowed. The kernel compares
  the file's own path, so it is not fooled either way (seen: a removal
  through `KEPT/` of a kept folder `Kept/` is denied). The interpreter's
  own removal refusals (a kept path inside a state folder, typed in the
  wrong case) can miss, with the kernel still behind them.
- The interpreter judges a program's arguments before it starts, and a
  path can change between that and the program's use of it. The kernel
  guard judges at the moment of use. The interpreter's own writes have
  no such gap (rule 1).
- The end of a grant, or any change to the owner's files, does not reach
  a program already running: its kernel profile is fixed until it exits.
- A cv job is guarded only when the `cv` client marks it, and cv's own
  registry and binary are writable under the guard; see "cv jobs".
- Work handed to a process that is already running leaves the guard,
  and safesh's log has no line for it. The guard is inherited by what a
  guarded program starts, not by what it asks another process to do.
  Gradle's daemon, a tmux server, the Docker daemon, an application
  opened with `open`, a job loaded with `launchctl` from a plist, and
  any other server that takes requests over a socket or Mach port, run
  the work outside the guard if they were started outside it. safesh
  sees and logs only the client program (`gradle`, `tmux`, `docker`,
  `open`, `launchctl`) as an ordinary guarded `run`. A daemon first
  started by a guarded command is inside the guard and stays there,
  also for later unguarded callers.
- A script with no `#!` line is interpreted by the library itself only
  when safesh applies no guard of its own (inside another sandbox,
  logged `inherited`); under the guard every program is started by
  `sandbox-exec`, so it runs inside the guard.
- File-edit tools, hooks and MCP servers are not shell commands. (Hooks
  and MCP servers started through the prefix are guarded; the harness's
  Edit and Write tools are not.)
- This stops mistakes. An agent that wants out can get the work done
  outside the guard. A start of a listed unguarded program, project
  command or pass-through is in the log. Work handed to a running
  daemon, a job sent to cvd by a client that leaves out the mark, and a
  rewritten settings file or `~/.local/bin` program are not.
- Every command line costs a second safesh process: about 7 ms more
  (`safesh -c :` went from 10 to 17 ms, median of 60, 27 December).
- macOS only. `sandbox-exec` is deprecated by Apple but is what Chromium,
  SwiftPM, Codex and Jevons use. On other systems the package builds and
  the interpreter's checks run; there is no kernel guard, and the tests
  the guard there is never applied; CI (Linux) runs the tests that need
  no seatbelt.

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
- `canary_test.go`: one test per finding of review round 1, each seen
  failing on `fbec90a` first. Recorder only; nothing is started.
- `guard_test.go` `TestKernelKeepsGitObjectsAndTheWayToListedFolders`:
  the kernel side of finding 7, with files the test made.
- `cmd/safesh/e2e_test.go`: the real binary, as a test build whose
  folder list opens one canary folder, started by the name
  `safesh-prefix` and through the launcher script: nested shells, the
  forged grant, the refusal in a subshell, the launcher's warnings. Like
  `guard_test.go` it skips inside a sandbox, so a run from under safesh
  does not cover it.
- `cmd/safesh/line_test.go`: the real binary: what a line leaves running
  is finished, a substitution's output is there when the line returns,
  servers do not hold the line, loops into closed pipes end, and killing
  the first process stops the line. Skips inside a sandbox.
- `cmd/safesh/outlive_test.go`: the real binary: loops from an earlier
  line are refused once their grant runs out or is revoked, or the policy
  stops loading; a late refusal is said by the session's next line; work
  left running is logged; `$!`, `kill` and `wait` with process IDs. All
  failed on `13f0ec8`. From the confirming review, failing on `d9d5ff6`:
  what the interpreter writes by itself and what a shell a command
  started writes to a file it was given are stopped too; a command cannot
  aim a late notice at another session; a vanished folder list refuses
  and a save that is not atomic does not; `kill` of a foreign group is
  refused. `internal/safesh/clock_test.go` judges `kill -1` and the rest
  with a starter that starts nothing. Skips inside a sandbox.
- `PIPESTATUS`: accepted for the trial. `docs/safesh-pipestatus-patch.md`
  is the local note on the library change; nothing was sent upstream.

- `canary2_test.go`, and the round 2 tests named in "Review round 2":
  one per finding, each seen failing on `0c4dca6` first. The process
  substitution tests swap the pipe and its folder for links and files
  inside the test's temporary folder; the kernel test removes only
  files the test made.

## Review round 1 (27 December 2026)

The review found safesh not ready for its trial. Each finding was
checked against the code; all ten were real. Fix commit for 1 to 5 and
7 to 10: `b4aa9c4` on `feat/safe-shell`. Finding 6 is the one commit on
cv's branch `guarded-jobs`.

| # | Finding | What was done | Canary |
|---|---|---|---|
| 1 | The path judged is not the path used: a dangling link is a plain name, `..` is removed by text | Rule 1. `realPath`, `absPath`, `removalPath` in `policy.go`; `open` in `shell.go`; `open_darwin.go`. Swept: `mv` destinations and sources, `rm -rf link/` and `link/.`, `..` after `cd` through a link, find start paths, the unguarded start (by real path) | `TestRedirectIsJudgedOnTheFileItWouldOpen`, `TestRemovalIsJudgedOnTheEntryItWouldRemove`, `TestTheRealBinaryUnderTheLauncherName` (the forged grant) |
| 2 | Loose wrapper modelling lets any program ride an unguarded rule; `=` words skipped | Rule 2. `exempt` in `policy.go` takes the first word only; `unwrap` is used by the removal check alone, reads `env -S` and `-C`, and takes `NAME=value` only after `env` and `sudo`. Swept: options before find's paths, `find -f` | `TestOnlyTheListedProgramItselfRunsUnguarded`, `TestRemovalCheckSeesThroughWrappers` |
| 3 | Default unguarded rules are open doors | `default_policy.yaml` lists none: `sandbox-exec`, `swift` and `codex` are gone (swift runs inside the guard with `--disable-sandbox`, seen). A program in a writable folder is never let out; loader and toolchain variables are removed from an unguarded start. What safesh cannot enforce is a stated limit | `TestDefaultsLetNothingOutOfTheGuard`, `TestAListedProgramACommandCouldReplaceStaysGuarded`, `TestNamedSelfSandboxingProgramsRunUnguardedAndLogged` |
| 4 | Nested shells fail under the launcher's name | `main.go`: a nested start is never read as the prefix form, and the binary re-enters itself by its real path | `TestNestedShellsUnderTheLauncherName`, `TestTheRealBinaryUnderTheLauncherName` |
| 5 | A refusal can be silent and exit 0 | `refuse` and `run` in `shell.go`: any refusal makes the status 126, the message is on safesh's own standard error, and the run is stopped there, so "the rest did not run" is true | `TestARefusalIsAlwaysLoudAndNeverZero`, e2e |
| 6 | cv jobs escape through cvd | cv branch `guarded-jobs`; see "cv jobs run under the guard". The `[cv, -d, gate]` trial entry is removed | cv `cmd/cv/guard_test.go` (three tests) and the run described in that section |
| 7a | From a worktree the main `.git` is removable | Objects and packs are kept by the kernel in every repository in scope; a typed removal of the git folder, objects, refs, reflog, `packed-refs`, `HEAD` or `config` is refused. Refs cannot be kept by the kernel (stated limit) | `TestProfileKeepsListedFoldersAndGitObjects`, `TestKernelKeepsGitObjectsAndTheWayToListedFolders` |
| 7b | A projects folder inside a state folder can be renamed away | The profile denies removing or renaming every listed folder and each folder above one | the same two tests |
| 7c | `~/think` is a repository listed as a projects folder | A projects folder that is a repository is a project; `--check` notes it | `TestAProjectsFolderThatIsARepositoryIsAProject` |
| 8 | `--check` cannot print `ok` on the defaults; the launcher hides the report; `Check` skips project commands and pass-through | `Check` in `policyfile.go` covers both and separates warnings from notes; the defaults give `ok`; `claude-safesh` prints the report at status 1 | `TestDefaultFilesLoad`, `TestCheckCoversProjectCommandsAndPassThrough`, `TestLauncherPrintsCheckWarnings` |
| 9 | Pass-through gets the harness environment | No built-in entries and none in the trial steps; a pass-through start gets a fixed `PATH`, no startup files and no loader variables | `TestPassThroughEnvironmentIsScrubbed`, `TestPassThroughGetsTheFixedPath` |
| 10 | Inside another sandbox safesh applies no guard and does not log it | An `inherited` line in the log, once a run | `TestInheritedGuardIsLogged` |
| nits | `testing` in the shipped binary; control characters in profile strings; a missing owner file is silent; this document's status line | `mustFake` is set from a test file; a path with a control character is refused by the loader and left out of any profile, and quotes are escaped by the profile language's own rule; `--check` notes and logs that a default is in force; status line rewritten | `TestProfileTakesNoControlCharacters`, `TestDefaultFilesLoad` |

## Review round 2 (27 December 2026)

Round 2 read the round 1 fixes: seven of ten held, and safesh was still
not ready. Each finding was checked against the code and all were real.
safesh fixes are in `feat/safe-shell` (commit named in the branch log as
"safesh: review round 2"), cv's in `guarded-jobs`. Every canary was run
against the old heads (`0c4dca6`, cv `38d9b1c`) and failed there.

| # | Finding | What was done | Canary |
|---|---|---|---|
| 1 | Process substitution: the library made a pipe in `$TMPDIR` and opened it by path with create and truncate, outside the open handler, so a swap for a link wrote a file the policy never judged | safesh's own handler (`procsubst.go`): a private folder in a judged temporary folder of the policy, never `$TMPDIR`; the pipe made and opened relative to that folder's descriptor, no link followed, nothing created or truncated, and it must be a pipe. Swept: the library's other file operations are the consumer open, the subshell open, its unblock open, `mkfifo` and the cleanup, all now here; the script-without-`#!` path is not reached under the guard (limit) | `TestProcessSubstitutionOpensOnlyThePipeItMade`, `TestProcessSubstitutionIgnoresTheCommandsTMPDIR` |
| 2 | `cv -resume` from inside the guard ran an unmarked job unguarded | A resume carries the requester's sandbox state; the mark is sticky toward guarded | cv `TestAResumeFromInsideASandboxRunsTheJobGuarded` |
| 3 | The cv supervisor's own file operations and its `git` ran outside the guard | Removals and `mkdir` go through the guard shell or are skipped with a line in the log; `.cv` writes ask `--may-write` first; `git` and the notice client start through the guard shell; a guarded job never reaches a runner | cv `TestAGuardedJobsSupervisorActsThroughTheGuardShell`, `TestAGuardedJobStartsGitThroughTheGuardShell`, `TestAGuardedJobAsksBeforeWritingItsStateFolder`, `TestGuardedJobsNeverReachARunner`, `TestAGuardedJobsNoticeIsSentThroughTheGuardShell` |
| 4 | A refusal in a nested shell was an ordinary exit status and could be silent | The nested shell reports on a pipe of its own to the shell that started it, which counts it as its own: 126, the message on the outermost standard error, the rest not run | `TestARefusalInANestedShellIsTheCommandLinesOwn` (real binary) |
| 5a | cvd accepted an old client, which drops the mark | A protocol number in every start and resume request; cvd refuses one without it | cv `TestCvdRefusesARequestWithoutTheGuardProtocol` |
| 5b | cv's job registry is writable by guarded programs | Not fixed: not small, and not enough alone. A stated limit in "cv jobs" | none |
| 6 | `F_GETPATH` was handed a buffer the collector could move | A heap buffer, pinned for the call (`open_darwin.go`) | none (not observable in a test) |
| 7 | Work handed to an already-running process leaves the guard with no log line, and this document said each such start is logged | Stated in "Limits"; the false sentence is gone | none |
| 8 | Git objects were kept per project in scope, so a command outside any project, or naming none, left other repositories' objects removable | Kept by name under every projects folder, at any depth | `TestKernelKeepsObjectsOfEveryRepositoryUnderAProjectsFolder` |
| config | The irreplaceable state folders were removable whole | Six `never_remove` defaults. The mechanism cannot tell a removal of the folder from a removal inside it, so nothing inside is removable under the guard: the safer side, and its cost is stated | `TestDefaultFolderListKeepsIrreplaceableState` |
| nits | A `.git` file's text chose a project command's project; removal scope widens from argument words; cv's sandbox probe missed a sandbox that allows `/private/var/db`; `<>` missing from the known gaps; grant files never deleted | The main repository must name the worktree back; the widening is by design and now stated under rule 2 and in the limits; a second probe; `<>` pinned and listed; run-out grant files are deleted by `--check` and the grant commands | `TestProjectCommandsRunUnguardedOnlyInTheirProject`, cv `TestTheClientKnowsItIsInsideASandboxThatAllowsTheProbe`, `TestKnownGapsStillDiffer`, `TestGrantFilesThatRanOutAreDeleted` |

## Review round 3 (27 December 2026)

Round 3 passed safesh for the one-worker trial with four conditions.

| # | Condition | State |
|---|---|---|
| 1 | Find out who else the new cv would mark, before it is released | Tried with the new cv on its own state folder. Threads in T3 on Claude, Codex, Grok, Cursor and Antigravity run in no sandbox and are not marked. A command under Jevons's `scripts/sandbox.py` is marked, and one in Codex's own sandbox (workspace-write or read-only) is refused as guarded. None of the 11,077 cv jobs of the 30 days before came from either. Decided: only safesh's guard marks a job. Built on cv's branch `worker/guard-mark` and here (`GuardMark` in `internal/safesh/profile.go`), tried from all of these again, and not released: it has its own review first (cv 🎯T81) |
| 2 | `never_remove` misses state of the same class | Added, with a sweep for more: `default_folders.yaml` |
| 3 | Three lines for the trial worker's brief | In step 7 of "Enabling the one-worker trial" |
| 4 | Every `cv` on `PATH` and cvd are replaced together | Not done; after the release |

Its findings, all low, are not fixed:

| Finding | Target |
|---|---|
| A swapped substitution pipe gives status 1, the line goes on and nothing is logged; the table above says the line stops | 🎯T100 |
| The nested shell's report descriptor survives only by how descriptors are laid out | 🎯T101 |
| The log records only `"$@"` for cv's argv commands | 🎯T102 |
| `InsideGuard` kept the single probe | 🎯T103 |
| Four tests fail with `TMPDIR` under `/tmp` or on a long path | 🎯T104 |
| A guarded `cv -resume` marks other people's jobs, and the log gives the wrong reason | cv 🎯T82 |
| cv's baseline write follows a link at the file | cv 🎯T83 |
| A guarded process can talk to `cvd.sock` itself | cv 🎯T84 |
| cv's comment on a sandbox that denies only the network is wrong: such a caller is marked | cv 🎯T85; with cv's branch `worker/guard-mark` such a caller is not marked, and a test holds it |
| cv starts `open` by `PATH` | cv 🎯T86 |
