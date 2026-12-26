# PIPESTATUS in mvdan.cc/sh: a local note

Status: a note for the owner. Nothing has been sent upstream, no issue
or pull request is open, and the library is not patched or vendored
here. Whether to raise it with the project is the owner's call.

## The gap

`mvdan.cc/sh/v3` v3.15.0 (the interpreter safesh uses) does not set
`PIPESTATUS`. A script that reads it gets an empty value instead of an
error:

```sh
make test 2>&1 | tail -20; echo "exit ${PIPESTATUS[0]}"   # prints "exit "
```

The owner's agents write this (or zsh's `${pipestatus[1]}`) about once
in 400 commands, to keep a command's status when its output is piped
through `tail` or `grep`. Under safesh the status is silently lost, so
an agent may take a failed build for a passed one. `set -o pipefail`
works and is the substitute: `set -o pipefail; make test 2>&1 | tail -20`
exits with make's status.

`TestKnownGapsStillDiffer` (`internal/safesh/bash_test.go`) pins the gap,
so an upgrade that closes it fails that test and the note can go.

## Where the change would go

`interp/runner.go`, in `(*Runner).cmd`, the `*syntax.BinaryCmd` case for
`syntax.Pipe` and `syntax.PipeAll` (about line 760 to 815 in v3.15.0).
Each side runs in a subshell runner: `r2` for the left, `r3` for the
right (or `r` itself under `lastpipe`). After `wg.Wait()` both exit
statuses are known, and only `pipefail` reads the left one today.

A pipeline `a | b | c` parses as `(a | b) | c`, so the left side of the
outer pipe is itself a pipeline. The statuses have to be collected
through that nesting:

1. Give `Runner` a field, say `pipeStatus []uint8`, that a pipeline
   sets when it finishes.
2. After `wg.Wait()`: if `cm.X` is itself a pipe `BinaryCmd`, take
   `r2.pipeStatus` (the left pipeline's list), otherwise a one-element
   list of `r2.exit.code`. Append the right side's status. Store the
   result in `r.pipeStatus`.
3. A simple command that is not part of a pipeline sets `r.pipeStatus`
   to its own status alone, as bash does (`true; echo ${PIPESTATUS[@]}`
   prints `0`). The cheap place is where `r.exit` is settled at the end
   of `(*Runner).stmt`, skipping pipeline elements.
4. In `interp/vars.go`, `(*Runner).lookupVar` already answers special
   names (`#`, `@`, `RANDOM`, …). Add `PIPESTATUS` there as an
   `expand.Indexed` variable built from `r.pipeStatus`.

Things to settle in a real patch: bash resets `PIPESTATUS` after every
foreground command, including the `echo` that reads it, so it must be
read before it is overwritten (expansion happens first, so
`echo ${PIPESTATUS[0]}` works); a subshell or command substitution
starts with a copy; and zsh's lower-case `pipestatus`, which is
one-based, is a zsh feature the library's bash variant should not gain.

## What safesh does meanwhile

Nothing in the interpreter. Agents that use it under safesh should be
told to use `set -o pipefail` (a line for the worker's brief in the
trial). A check in safesh that refuses a script reading `PIPESTATUS`
would turn the silent miss into a loud one; it is not built, because
the owner accepted the gap for the trial.
