# Safety integration, 2026-11-20

Two unmerged branches implemented the same safety targets:

- `fix/doit-safety` (16 November, four commits on `master`, not reviewed):
  T40–T45.
- `filler/t40-fail-closed` (20 November, two-model, on `chore/hygiene-init`):
  T40, T41, T43–T47, T48.1/3/4/5/6/7/8/9/11/14/15, race detector in CI.

They conflict in 13 files. This branch, `filler/safety-integrated`,
replaces both. Rule applied for each target: take the sound
implementation, prefer the simpler, and when both are sound keep the one
with the better tests and port the other branch's tests onto it.

## Base

The branch sits on `chore/hygiene-init` (4cac40c), the branch the main
checkout is on. That branch is `master` plus three commits (honest
`hygiene.yaml`, the entropy-audit T48.x targets, and the T42 fix).
`filler/t40-fail-closed` was cut from it, and the T48.x ledger entries the
work closes exist only there. Built on `master`, this branch would conflict
with `chore/hygiene-init` in `bullseye.yaml` and `internal/audit`.
On `chore/hygiene-init` it fast-forwards the branch in use, and still
merges into `master` because `chore/hygiene-init` itself is a
fast-forward of `master`.

## Per-target decisions

| Target | Taken | Why |
|---|---|---|
| T40 fail closed | `filler` | Both refuse any non-Allow result. `filler` routes `Execute` and `ExecuteStreaming` through one guard (T48.11), so the rule exists once; `fix` duplicates it in both functions. `filler` also stops the MCP handler when elicitation fails instead of falling through to `Execute` (T48.1). `fix`'s L1-and-L2 marker test is ported. |
| T41 human-minted tokens | `filler`, hardened | `fix` adds a provenance flag but binds the token to `strings.Fields(command)` only. `filler` binds it to the exact command string, working directory, environment and timeout, and removes engine issuance entirely. Added here: a token never overrides a non-bypassable L1 deny (the old `allow_once` path used `Retry`, which kept permanent rules). `fix`'s self-approval replay test is ported. |
| T46 dry run does not spend tokens | `filler` | Same idea in both (`Check`/`Peek`). `filler`'s works on the scoped token. `fix`'s test (repeated dry runs, both execution modes, replay denied) is ported. |
| T47 `doit_approve` does not spend tokens | `filler` | Only `filler` fixes it; `fix` still consumes the token in `doit_approve`. |
| T43 audit chain advances only after a write | `filler` logger, `fix` error surfacing | `fix` is unsound with two doit processes on one log (each Claude Code session starts its own server): each keeps its own in-memory `seq`/`prev_hash` and they fork the chain on disk. `filler` locks a sidecar file and re-reads the tail when another writer moved it, returns `ErrAuditFull` instead of silently dropping entries, and refuses a corrupt tail. `filler` only prints audit failures on the server's stderr, which the agent never sees; `fix` returns them in the command result (exit 2 after a successful command, annotated denial reasons, errors from script approval and from phase-1 elicitation). That surfacing is ported, with `fix`'s fault-injection rollback test rewritten against the `filler` logger. *After the senior review the log is checked before a command runs, a full log rotates, and a record lost during a run keeps the real exit code with `AuditError`; see "Audit log integrity".* |
| T44 learned-policy store | `filler` | Both lock the read-modify-write span with an in-process and cross-process lock. `filler` also serialises L2 reload with publication (so a slow reload cannot publish an older snapshot over a newer one), reloads after `doit_policy_delete`, and shares one `internal/filelock` package with the audit log. `fix`'s barrier-synchronised six-process test and its concurrent `RecordDecision` test are ported. |
| T45 repo read confinement | `filler`, hardened with `fix`'s rule | `filler` pins an `os.Root` for the engine's lifetime and is what T48.9 builds on, but it checks the allowlist only on the requested name: `go.mod -> secret.txt` inside the root is read. `fix` also checks the resolved name. Both checks are applied here, plus an identity check after open (the opened file must be the regular, non-symlink file at the resolved path) and a non-blocking open so a FIFO named `go.mod` cannot hang the handler. `fix`'s symlink tests are ported. |
| T48.14, T48.15, T48.9 | `filler` | Only `filler` has them. Cherry-picked. |
| T48.7 GNU `rm --recursive` | `filler`, hardened | Cherry-picked, plus: GNU getopt accepts any unambiguous prefix (`--r`, `--rec`), and `/bin/rm` is the same program. Both bypassed the permanent rule. |
| `AGENTS.md` on the allowlist | new | The T45 resolved-name rule refused the common `CLAUDE.md -> AGENTS.md` symlink, in `doit_repo_read` and in project discovery. |
| T48.8 script bytes | new design | Replaces `filler` commit 1974bf4. See below. |
| Test isolation | new | Each package that can build an engine runs its tests under a temporary `HOME`, so no default path can reach the host's policy, audit, approval or duration files. `filler`'s explicit test paths are kept as a second layer. |
| Race detector in CI | `filler` | Cherry-picked. |

## Script execution (T48.8)

1974bf4 ran the interpreter on a private temporary copy of the approved
bytes. `$0` then named the temporary file, so `dirname "$0"` pointed at
the temporary directory.

The replacement opens the script once (non-blocking, so a FIFO cannot
hang the gate), checks with `fstat` that it is a regular file, reads it
from that descriptor and hashes those bytes. If the hash is approved,
the interpreter runs those same bytes as its command string, and the path
as the agent wrote it becomes `$0`:

```
<interpreter> [flags] -c <approved bytes> <path as written> <args...>
```

The bytes are in the interpreter's argument vector, so nothing written to
the file after the read can change what runs. `$0`, `dirname "$0"`,
`$@` and the working directory are what a normal `bash path args` run
gives. The interpreter is the one named in the command (`/bin/bash` stays
`/bin/bash`), and for `./script` it is the shebang's interpreter with its
option flags (`#!/bin/bash -e` keeps `-e`). The command string is passed
as an argument, so it works the same on macOS and Linux.

Paths not taken:

- *Execute through a descriptor* (`. /dev/fd/3`, or `bash /dev/fd/3`)
  makes `BASH_SOURCE`, and in zsh `$0` itself, name `/dev/fd/3`. If the
  descriptor is the original file, in-place writes after the check still
  change what runs.
- *Execute the real path and refuse if it changed* cannot be a guarantee:
  shells read scripts incrementally, so the file can change after any
  check and before or during the run.

Residual gap, stated plainly:

1. `BASH_SOURCE` is empty when bash runs a `-c` string, so
   `dirname "${BASH_SOURCE[0]}"` would silently give `.`. The gate
   therefore refuses, with an explanation and before asking for approval,
   any script whose bytes mention `BASH_SOURCE` (macOS `/bin/sh` is bash
   and honours it too). Such scripts must use `$0` to run through doit.
   zsh's `%x`/`%N` prompt escapes and `funcsourcetrace` name `zsh` rather
   than the script; they are not detected.
2. Size: the bytes must fit in one argument. Scripts over 128 KiB (Linux
   `MAX_ARG_STRLEN`) and scripts containing NUL bytes are refused.
3. The script body is visible in the process list while it runs.
4. The bytes follow `-c`, where bash, sh, zsh and dash read an argument
   that starts with `-` or `+` as more options (`--`, `-`, `-e`, `+x`)
   and then run the next argument, the script path, as the command
   string. A script whose first byte is `-` or `+` is refused, before
   approval and when already approved. Found by the integrator's read on
   2026-11-20; `TestScriptBodyReadAsInterpreterOptionIsRefused`.
4. Anything the script reads by path at run time is outside the approval:
   files it sources or executes, and `exec "$0"` or other re-reads of its
   own path. So are the interpreter (an unqualified `bash` is whichever
   comes first on doit's `PATH`) and its start-up files (zsh reads
   `.zshenv` before every script; bash reads `$BASH_ENV`). This is the
   existing script-hash trust model. Since the senior review it is stated
   where users read it: the README, the agent guide, STABILITY.md and the
   approval prompt itself.
5. Approval and execution are two reads. A file changed after the human
   approved it hashes differently at execution and is escalated again,
   not run.
6. Interpreter options that consume an argument or change where commands
   come from (`-c`, `-s`, `-i`, `-o`, `-O`, `--…`) are refused, as are
   unusual shebangs (`env -S …`, non-option shebang arguments).
7. A symlinked script runs the bytes read through the link, with the link
   path as `$0`, which is what the shell does without doit.

## Senior review, 2026-11-20

A senior reviewer held the branch at 8cda2d3. A second reviewer's run
had stopped on a tool failure and left an uncommitted repair to the
audit logger; it is kept as
`docs/review-patches/2026-11-20-reviewer-audit-resume.patch` (see the
README beside it) and was not applied. The held points and what was
done:

| Note | Outcome |
|---|---|
| A logger that finds its log truncated, replaced or rewritten carries on appending, so `Verify` passes with entries missing | Fixed: anchor checks, below (🎯T57) |
| The reviewer's repair re-verifies the whole log on most appends with several servers, and after a rotation every server stops until restarted | Not taken. Incremental reads and a rotation that running servers follow, below |
| A torn final line switches auditing off for the session (the engine continues without a logger) | Fixed: a torn tail is repaired and recorded; the engine always has a logger and refuses commands while the log is unusable (🎯T54) |
| A gated script's arguments are not shell-expanded: `bash deploy.sh ~/out *.txt "$HOME"` passes those literal strings, silently | Fixed by refusal, below (🎯T58) |
| A successful command reports exit 2 once the audit log is full | Fixed. The log no longer fills: it rotates at `max_size_mb`. Commands are refused *before* they run when the log cannot be extended. If the log breaks while a command runs, the result keeps the command's own exit code and reports `AuditError` / `audit_error` (the MCP result is an error). Exit 2 was indistinguishable from the command failing, which invites an agent to run a command that succeeded a second time |
| `bash -c` and `sh -c` are refused outright | Intended, and now said in the refusal. Inline code is not a script file whose content can be approved, and the wrapper hides the real command from policy: L1 rules read the first word, so `bash -c 'rm -rf /'` would not meet the `rm` rule. doit already runs every command with `sh -c`, so the user (or agent) sends the inner command itself, which policy then checks; code that needs syntax `sh` lacks goes in a script file and is approved by content |
| The residual gap of script approval (sourced files, the interpreter on PATH, its start-up files) is stated only in a design note | Stated in the README, the agent guide, STABILITY.md and the approval prompt. The start-up-file claims were checked on this machine: `ZDOTDIR=d zsh -c …` runs `d/.zshenv`, `BASH_ENV=f bash -c …` runs `f`, macOS `sh -c …` reads neither |

## Audit log integrity (🎯T57, 🎯T54)

### Design

Each logger keeps an **anchor**: the identity (device and inode) of the
file it last wrote to or read, the byte range of the last entry it
verified there, and that entry's seq and hash. Every operation takes the
sidecar lock, then brings the anchor up to date before doing anything:

1. **Same file.** The file must be at least as long as the anchor's end,
   and the bytes at the anchor's range must still parse to an entry with
   the anchor's seq and hash. Everything after it, which other servers
   appended since, is read once and must continue the chain entry by
   entry. The anchor moves to the end. Cost per append is the anchor
   entry plus what others wrote since, so each byte is read once per
   server (`TestOtherWritersAreReadOnce` bounds it at twice the log size
   over 400 alternating appends), never the whole log per append.
2. **A different file** at the path is accepted only as a rotation: its
   first entry must be a rotation record naming an archive beside it. The
   logger follows the names back (at most 64 hops) until it reaches the
   archive with its own inode, checks its anchor there, and reads forward
   through every archive to the current file, each link continuing the
   chain. Anything else is a replacement and is refused.
3. **No file** where the anchor's file was is refused (deleted or
   moved), unless a rotation was interrupted, below.
4. **A logger with no anchor** (a server starting) trusts the last
   complete entry it finds, after checking that entry's own hash. Older
   entries are `doit_audit_verify`'s job.

A refused check leaves the anchor where it was, and the next request
checks again, so putting the file back (or rotating properly) is the
recovery; no restart.

**Rotation** is the defined way to change files: automatic when an
append would take the file past `audit.max_size_mb` (if it holds
anything besides its own rotation record), or on `doit_audit_rotate`.
Under the lock, after the anchor reaches the end: write
`audit.jsonl.next` holding one record (seq N+1, `prev_hash` of entry N,
`rotated_from: audit.jsonl.N`) and sync it; rename the log to
`audit.jsonl.N`; rename `.next` to the log; sync the directory. The
archive keeps its inode, which is what lets other servers recognise it.
If a crash stops this after the first rename, the next writer (running
or new) finds no log and a valid `.next`, and completes the rename. A
`.next` left by a crash before the first rename is ignored and replaced
by the next rotation. doit never deletes archives.

**Torn tail.** The commit point of an append is the fsync of a complete,
newline-terminated line; a failed write is truncated back. Bytes after
the last newline can only be a writer that stopped part-way (killed, or
a write error whose rollback also failed), because no doit writer is
mid-append while the lock is held. The next writer, under the lock,
truncates them and appends an `<audit-torn-tail>` entry recording the
offset, length, SHA-256 and the bytes themselves (first 64 KiB). A
complete line that is not a valid entry is not a torn tail: it is
damage or tampering, and is refused. A failed rollback no longer latches
the logger off: its leftover bytes are a torn tail to the next append. A
crash between the truncate and the record loses bytes that were never a
committed entry.

**Fail closed.** The engine always has a logger (it can no longer be
built without one) and calls `Check` before running a command or an
approved script; a script approval is recorded before it takes effect,
as before. If the check fails, nothing runs: exit 1, `not run: audit
log …: <reason>`, `AuditError` set. If the log breaks while the command
runs, the record is reported missing alongside the command's real exit
code.

**Verify** accepts a file that starts with a rotation record. When the
archive is present, Verify checks that archive's whole chain, including
archives it names in turn, and checks that its last entry is the one
the record follows. An archive an operator deleted cannot be checked.
A cycle in the archive names is an error.

### Threat model

The attacker can write the log file and its directory (as the user, or
as an agent running a command through doit that policy allowed), but
cannot change the memory of a running doit server, and does not know
anything doit does not also write to disk: the chain is unkeyed SHA-256.

It **cannot**, on a server that has already seen an entry, make that
server extend a log that dropped or replaced what it saw:

- truncating, deleting, moving, replacing or rewriting the file,
  including rewriting it as a longer valid chain or editing the anchor
  entry in place with its hash recomputed, makes the next append fail
  with the reason, and the command that would have been recorded does
  not run;
- the same changes in the window after the anchor check and before the
  write fail that append: the entry is accepted only when the bytes at
  the anchor are the ones just written and the path still names that
  file. A splice is truncated back; a replace is refused;
- an edit after the anchor that breaks the chain (an altered entry
  among other servers' appends) is refused;
- a fake rotation is refused: the archive must be the file the server
  wrote to (same inode), still hold its anchor, and chain unbroken
  into the new file;
- a command that truncates or moves the log runs (it passed the
  pre-check), but its result reports the missing record, and every
  later command on that server is refused.

Edits before a server's anchor that leave the anchor's bytes intact (an
earlier entry altered without recomputing what follows) are not seen by
the append check, which reads only the anchor and new data. They break
the chain. `doit_audit_verify` reports them, including when they are in
an archive: Verify follows rotation records and checks each archive's
chain, not only its last line. Recomputing the chain through the anchor
changes the anchor's hash, which the append check sees while that entry
is still the anchor. After the server has followed a rotation, the
anchor is in the new file, so a recomputed archive is caught by Verify
and not by the next append.

It **can hide or forge**:

- anything a new server will trust. A new server anchors on the last
  complete entry and does not ask servers that are already running, so
  replacing the file hides history from the log as soon as any new
  server starts, even while an older server is still up and refusing
  the replacement. With no server running, the same replacement is
  indistinguishable from the real log: the chain is unkeyed and can be
  recomputed end to end, and `Verify` passes;
- an entry no other running server has read yet, by deleting it before
  those servers catch up. The writer, still running, refuses its next
  append, but the others extend the shortened log and `Verify` passes,
  so the entry is gone from the file;
- authorship: anyone can append a well-formed, correctly chained entry
  (a fake "allow"), and running servers accept it as another writer's;
- a torn tail. Bytes after the last newline are removed and recorded,
  not refused, because a crash leaves the same shape. Stripping the
  newline from an entry nobody else has anchored yet is how the
  deletion above is disguised as a crash;
- old archives, once no running server's anchor is in them: deleting
  one is indistinguishable from an operator reclaiming disk, and
  Verify then checks the surviving file only.

Closing those needs a witness outside the attacker's reach: a keyed MAC
whose key the agent cannot read (doit runs with the user's privileges,
so it has nowhere to keep one), or anchors published to an append-only
service. Neither is in scope. The audit log is evidence for a user
reviewing an honest-but-mistaken agent, and a tripwire for crude
tampering, not proof against an attacker with the user's privileges.
This is also why doit must be the agent's only execution path
(README, "Security model").

### Rejected alternatives

- *Re-verify the whole log when it has grown* (the uncommitted repair):
  with several servers nearly every append sees growth, so cost is
  quadratic in the log. And refusing every inode change stops all
  running servers after any rotation until restarted.
- *A head file beside the log* recording the last seq and hash: it lives
  in the same directory with the same permissions, so it adds nothing an
  attacker cannot rewrite with the log, and it is one more file to keep
  consistent across crashes.
- *Keep the torn bytes in place, terminated, and have Verify skip them*:
  every reader would need to understand the exception, and a crash
  during the repair leaves a state that looks like tampering.
- *Refuse when full instead of rotating*: blocks all work until someone
  acts, and the cap was never a disk budget once archives are kept. It
  is now documented as the rotation size.

## Script arguments (🎯T58)

Since T48.8 the approved bytes run as `<interpreter> -c <bytes> <path>
<args>`, so the arguments reach the script from doit's own tokenizer
with no shell in between. Two ways to make that right:

1. **Expand them as the shell would** and approve and log the expanded
   values. That means implementing tilde, parameter, brace and pathname
   expansion with `sh`'s exact rules (which differ between macOS `sh`,
   bash in POSIX mode, and Linux `dash`: only the former expands
   `{a,b}`), in doit's environment rather than the user's, and refusing
   command substitution anyway, since running `"$(…)"` to find an
   argument would execute code before approval.
2. **Refuse any word the shell would expand**, naming the word and how
   to pass it.

Chosen: refuse. A gatekeeper should not reimplement a shell to decide
what a command means; a refusal costs the agent one rewrite (a full
path instead of `~/out`, the file names instead of `*.txt`, a quoted
word to mean it literally), and what is shown, approved, logged and run
is then the same text. A word is refused for a leading unquoted `~`, an
unquoted `*`, `?`, `[` or `{`, a leading unquoted `#` (a comment, so the
shell would drop the rest of the line), or `$` or a backquote inside
double quotes. An unquoted `$`, backquote or other metacharacter, and
now an unquoted newline, still make the command a plain shell command
for normal policy.

For the forms it accepts, the tokenizer now does POSIX quote removal.
`TestScriptArgsMatchShell` runs 24 argument forms through both `sh -c`
and the gate and requires identical argv; against the T48.8 tokenizer
it found three more silent divergences, all fixed: empty quoted
arguments (`""`, `''`) were dropped, `\$` and `` \` `` inside double
quotes kept their backslash, and backslash-newline continuations were
kept. A fourth was found by reading the tokenizer and has its own test
(`TestNewlineIsACommandSeparator`): an unquoted newline, which separates
commands, became more arguments. (The T58 commit message says the oracle
found all four; it found three.)

"The approval covers the arguments that run": a script approval is by
content, and later runs of the same bytes with other arguments are not
asked again (unchanged, and documented). What changed is that the
arguments the prompt shows (`Arguments: [...]`, new) and the arguments
each run's audit entry records (`script_args`, new) are exactly the argv
the script receives, because nothing between the command line and the
script can change them.

Found and filed: 🎯T59. A script named in a command with an unquoted
metacharacter (`bash deploy.sh $X`, `bash deploy.sh | tee log`) is not
treated as a script invocation at all, so it skips the content gate and
runs on an L1/L2/L3 decision that never saw the script's bytes. This
predates the branch.

## Evidence

### How "fails on master" was shown

Each regression test was run against an export of `master`
(`git archive master`) in a scratch directory, with `HOME` pointed at a
throwaway directory. Where the API changed, a small test-only shim maps
the new name onto master's behaviour; on master every issued token is an
approval, so the shim is

```go
func approveForTest(t *testing.T, eng *Engine, req Request) string {
	token, _ := eng.tokenStore.Issue(req.Command, req.args())
	return token
}
```

| Target | Test | On master | Here |
|---|---|---|---|
| T40 | `TestExecuteFailsClosedWithoutL3` (L1/L2, retry, both modes), `TestExecuteCompoundCommandFailsClosed`, `TestPolicyAndExecutionSeeSameCommand`, mcptools `TestExecute_ElicitationErrorCreatesNoMarker` | exit 0, marker created | pass |
| T41 | `TestEscalationCannotSelfApprove` | escalation returned a token; replay ran, marker created | pass |
| T46 | `TestEvaluatePreservesApprovalForExecute` | second dry run: "unknown or expired approval token" | pass |
| T47 | `TestValidateApprovalThenExecute` | second check: "unknown or expired approval token" | pass |
| T43 | `TestLogFailedWritePreservesChain`, `TestConcurrentLoggersKeepOneChain`, `TestExecuteSurfacesAuditWriteFailure` | seq 3 after one failure; sequence gap; exit 0 with empty stderr | pass |
| T44 | `TestAppendEntriesConcurrent`, `TestAppendEntriesAcrossProcesses`, `TestRecordDecisionConcurrent` | kept 1/32, 10/48, 2/40 | pass |
| T45 | `TestReadRepoFileRejectsSymlinkEscapes`, `TestReadRepoFile_SymlinkEscape`, `TestReadRepoFile_SymlinkToDisallowedFile`, mcptools `TestRepoReadRejectsAgentRoot` | returned the secret | pass |
| T48.7 | `TestEvaluateDeniesGNURecursiveRm` | escalate | pass |
| T48.8 | `TestScriptFlipLoopNeverRunsUnapprovedBytes` | an allowed run executed the unapproved body | pass |
| T48.9 | cmd/doit `TestServerUsesStartupDirectory` | project deny rule ignored | pass |
| T48.14 | `TestQueryReportsMalformedEntries` | no warning | pass |
| T48.15 | `golangci-lint --enable-only unused` on engine and internal/policy | 3 issues | 0 issues |

Against the other branches:

- `fix/doit-safety`'s logger fails `TestConcurrentLoggersKeepOneChain`
  (two loggers on one file fork the chain).
- `filler/t40-fail-closed` (1974bf4) fails
  `TestApprovedScriptReadsSiblingThroughDollarZero` (`$0` was
  `$TMPDIR/doit-script-…`, and `cat` looked for the sibling in `$TMPDIR`)
  and `TestDirectScriptKeepsShebangOptions` (`#!/bin/sh -e` ignored).

### Cases added to defeat each fix

Guards added on this branch were each disabled once to watch their test
fail: the T41 permanent-deny check, the three T45 checks (resolved name,
post-open identity, non-blocking open) and the T44 reload ordering (which
did not fail; see below). The other cases are regression tests that pass
here; the T40 ones also fail against master.

- T40: retry with L3 off; L2 escalation; a compound command; a request
  whose `Command` was evaluated while its `Args` ran (fixed by making
  both use one string).
- T41: an approved `rm -r -f *`, and a command that matches a bypassable
  config rule first and a permanent Starlark rule later — both ran with
  `filler`'s token path, so a token now never overrides a permanent L1
  deny; sixteen concurrent uses of one token run once; every changed
  scope field (command, whitespace, cwd, env, timeout) is refused without
  spending the token.
- T46: a dry run for a different command neither allows nor spends.
- T43: short write, write error and sync error are rolled back; a
  failed rollback is reported; two loggers in one process; a refusal and
  a script approval whose record cannot be written; an MCP decision
  whose record cannot be written.
- T44: the stale L2 snapshot that an unserialised reload could publish.
  *Not demonstrated*: with the reload unserialised the assertion did not
  fail in 30 runs; the window is too small to hit without a hook.
- T45: `go.mod -> secret.txt` inside the root (`filler` read it); a
  symlink or `.doit` directory swapped in after resolution; a FIFO named
  `go.mod` (blocked the reader).
- T48.7: `rm --rec /home`, `rm --r .`, `/bin/rm -rf /`.
- T48.8: file replaced between hash and start; symlink retargeted
  between hash and start; file swapped during the approval prompt (this
  one was already refused on master); `BASH_SOURCE`; FIFO; oversize; NUL;
  interpreter options `-c`, `-s`, `-i`, `-o`, `-O`, `-xc`, `--norc`, `--`;
  `env -S` and non-option shebang arguments.

### Undo checks rerun after the senior review

A previous reviewer's undo checks for three fixes failed for the wrong
reason and were not rerun. Each fix was undone in the working tree, its
test run, and the file restored with `git checkout`; the tests pass
again after each restore.

| Fix | Undo | Test result | Right reason? |
|---|---|---|---|
| T47 | `TokenStore.PeekCommand` consumes the token (`check(…, false, true)`), as `doit_approve` did | engine `TestValidateApprovalThenExecute`: `approval check: unknown or expired approval token` on the second check. mcptools `TestApprove_PreservesHumanApproval`: `execution got deny: invalid approval token: unknown or expired approval token` | Yes: the check spent the token |
| T45, FIFO | `readResolved` opens without `O_NONBLOCK` | `TestReadRepoFileRejectsFIFO`: `reading a FIFO named go.mod blocked` after its 5 s guard | Yes: the open blocked |
| T48.1 | The MCP handler falls through to `Execute` when elicitation fails | `TestExecute_ElicitationErrorCreatesNoMarker` fails on its second assertion: the result is `Execute`'s escalation refusal (exit 1, `no deterministic rule matched`), not `Approval unavailable`. The marker is *not* created | Yes for T48.1: the handler dispatched. The marker stays absent because T40's guard refuses the escalation behind it |
| T48.1 + T40 | The above, and the engine guard runs anything but a Deny | `marker exists after elicitation failure` | Yes: this is the original bug, which needed both layers undone |

So the T48.1 test detects the handler change through its message
assertion; its marker assertion is the end-to-end property both layers
protect.

### Found and filed, not fixed here

- 🎯T54: an engine that cannot open its audit log (now including a torn
  tail) runs commands without auditing. *Fixed after the senior review;
  see "Audit log integrity".*
- 🎯T55: `policy.Allow` is the zero value of `Decision`, so a result that
  forgets to set one would be allowed.
- 🎯T56: an L2 learned allow matches only the first word. With a learned
  allow for `printf`, `printf ok && rm -r -f /tmp/x` is allowed; a human
  "allow always" for `git status` also allows `git status; rm -rf ~`.

### Test isolation

All packages that can build an engine run their tests under
`testhome.Main`, which points `HOME` and the XDG directories at a
temporary directory. `TestDefaultStoresAreSandboxed` fails if any
fallback path (audit log, config, learned policy, durations, script
approvals) is outside it.
