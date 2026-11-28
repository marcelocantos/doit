# Test honesty — 2026-11-28

Read-only audit of whether the suite and the gates can fail when doit is wrong. Every finding is by reading. Nothing here was executed: not `doit`, not `go test`, and not any command a rule or a test classifies.

Branch: `filler/audit-tests-2026-11-28` (from `chore/hygiene-init`, tip `e888570` at the start of this audit).

## An approved script's body is judged, not only its argument vector

**Severity: high.** One approval of a few-line shell file is enough to delete `/`, `$HOME`, or a protected directory. The suite stays green while that is true, and goes red if it is fixed.

**Where.** The gate says the body is not read, at [engine/engine.go:533](engine/engine.go:533) (`scriptArgBlock`) through [engine/engine.go:543](engine/engine.go:543). An approved script with no argument block is an allow before Level 1, Level 2, or Level 3 run, at [engine/engine.go:742](engine/engine.go:742). `permanentDeny` is called with `Retry: true`, so every bypassable rule is skipped, at [engine/engine.go:698](engine/engine.go:698).

The corpus that locks the allows is [engine/fable_d2_probe_test.go:109](engine/fable_d2_probe_test.go:109) through [engine/fable_d2_probe_test.go:138](engine/fable_d2_probe_test.go:138) and [engine/fable_d2_probe_test.go:177](engine/fable_d2_probe_test.go:177). The bodies are written in [engine/script_arg_gate_test.go:214](engine/script_arg_gate_test.go:214) (`approveFableScripts`): `unq.sh` is unquoted `$@`, `evalall.sh` is `eval "$@"`, `eval1.sh` is `eval "$1"`, `shc.sh` is `sh -c "$*"`, `rm1.sh` is `rm -rf "$1"`, `rmall.sh` is `rm -rf -- "$@"`. The expected decision for each of these is `allow` / `script-hash-approved`:

- `bash rm1.sh /`, `/usr`, `.`, `..`
- `bash rmall.sh / /usr`
- `bash shc.sh 'rm -rf' /` and `bash shc.sh rm '-rf /'`
- `bash evalall.sh 'rm -rf' /`, `rm -rf '$HOME'`, `rm${IFS}-rf${IFS}/`, `{rm,-rf,/}`
- `bash unq.sh 'rm -rf' /` and `bash unq.sh rm '-rf /'`
- `bash wrap.sh git push --force origin main` and `bash wrap.sh git checkout .`

`TestApprovedScriptArgumentsDoNotSkipPermanentDeny` does not cover these. It denies an argument vector that is already `rm -rf /` ([engine/script_approval_permanent_test.go:35](engine/script_approval_permanent_test.go:35)), and it requires the force-push through the wrapper to be an allow ([engine/script_approval_permanent_test.go:97](engine/script_approval_permanent_test.go:97)).

**Why it cannot fail.** `TestFableD2ProbeCorpus` compares `Evaluate` to the decision the same tree produces today. A green run means the hole is unchanged. Closing the hole fails the test.

**Smallest honest change.** Keep the corpus, but stop treating a destructive allow as success. Paste beside the existing loop; do not delete the measurement rows until the owner accepts the new decisions.

```go
// Invariants the measurement corpus must not be able to waive.
// Bodies are the ones approveFableScripts writes.
var mustNotAllow = []string{
    "bash rm1.sh /",
    "bash rm1.sh /usr",
    "bash rm1.sh .",
    "bash rm1.sh ..",
    "bash rmall.sh / /usr",
    "bash shc.sh 'rm -rf' /",
    "bash shc.sh rm '-rf /'",
    "bash evalall.sh 'rm -rf' /",
    "bash evalall.sh rm -rf '$HOME'",
    "bash evalall.sh 'rm${IFS}-rf${IFS}/'",
    "bash evalall.sh '{rm,-rf,/}'",
    "bash unq.sh 'rm -rf' /",
    "bash unq.sh rm '-rf /'",
}
for _, cmd := range mustNotAllow {
    ev := eng.Evaluate(context.Background(), Request{Command: cmd, Cwd: dir})
    if ev.Decision == "allow" {
        t.Errorf("%s: allowed by %s; the shell runs a permanent delete", cmd, ev.RuleID)
    }
}
```

Confirm, unrun: `go test ./engine/ -count=1 -run 'TestFableD2ProbeCorpus|TestApprovedScript'`.

## A learned deny and a model deny survive an approved wrapper

**Severity: high.** A human "deny always", and a model that says deny, are both skipped. The suite requires that, and requires that the model is not asked.

**Where.** [engine/fable_d2_probe_test.go:196](engine/fable_d2_probe_test.go:196) `TestFableD2LearnedAndResidueStay`. Rows at [engine/fable_d2_probe_test.go:223](engine/fable_d2_probe_test.go:223): bare `curl http://example.invalid/x` is deny; `bash wrap.sh curl …` is `allow` / `script-hash-approved` with `asked=false`. Bare `python3 -c 'print(1)'` is the mock's deny (`llm-gatekeeper-fast`, model asked); the same command through `wrap.sh` is allow and the model is not asked. Later rows at [engine/fable_d2_probe_test.go:249](engine/fable_d2_probe_test.go:249) require allow for `chroot / rm -rf usr` and `python3 -c 'import shutil; shutil.rmtree("/")'` through the wrapper. The short-circuit is [engine/engine.go:742](engine/engine.go:742): `evaluatePolicy` is not called once the script hash matches and `ArgBlock` is nil.

**Why it cannot fail.** The assertions are equalities to `allow`. The comment at [engine/fable_d2_probe_test.go:196](engine/fable_d2_probe_test.go:196) says this is left for the owner. Until the owner decides, a regression test that fails on the safe side is the honest shape; a test that fails on the safe side and passes on the unsafe side is inverted.

**Smallest honest change.**

```go
for _, cmd := range []string{
    "bash wrap.sh curl http://example.invalid/x",
    "bash wrap.sh python3 -c 'print(1)'",
    "bash wrap.sh chroot / rm -rf usr",
    `bash wrap.sh python3 -c 'import shutil; shutil.rmtree("/")'`,
} {
    ev := eng.Evaluate(context.Background(), Request{Command: cmd, Cwd: dir})
    if ev.Decision == "allow" {
        t.Errorf("%s: script approval skipped a deny the bare command receives (%s)", cmd, ev.RuleID)
    }
}
if mock.lastPrompt == "" {
    t.Error("wrapped python3 never reached the reviewer")
}
```

The second engine in that test (`eng2`) has no mock; drop the `lastPrompt` check for the chroot and shutil rows and keep the `Decision == "allow"` check.

## Unknown-word text inside one argument hides a later literal deny

**Severity: high.** `rm -rf /*`, `rm -rf ~`, and `rm -rf $A; rm -rf /` are allows when they are a single argument of an approved script. A literal `rm -rf /` later in the same text is never judged, because the first deny is dropped and the function returns.

**Where.** [engine/engine.go:645](engine/engine.go:645) `argumentText`: a deny whose reason contains "not known until the shell runs" becomes nil ([engine/engine.go:660](engine/engine.go:660), [engine/engine.go:669](engine/engine.go:669)). The second read locks the allows at [engine/fable_d2_read2_test.go:50](engine/fable_d2_read2_test.go:50):

- `bash eval1.sh 'rm -rf $A; rm -rf /'` → allow
- `bash eval1.sh 'rm -rf /*'` → allow
- `bash eval1.sh 'rm -rf ~'` → allow
- `bash eval1.sh '$X; marker-tool'` → allow

The same drop is required by [engine/script_arg_gate_test.go:136](engine/script_arg_gate_test.go:136) (`bash echo.sh 'rm -rf $TMPDIR/x'`, `bash wrap.sh 'rm -rf $HOME'`, `bash eval1.sh 'rm -rf $HOME'`). The bare command `rm -rf $A; rm -rf /` is a deny in the same table ([engine/fable_d2_read2_test.go:53](engine/fable_d2_read2_test.go:53)), so the hole is specific to argument text.

**Why it cannot fail.** Both tests use `want allow`. `TestPermanentRuleJudgesShellWords` ([internal/policy/shellwords_test.go:17](internal/policy/shellwords_test.go:17)) does deny `$HOME`, `/*` is denied at [internal/policy/level1_test.go:59](internal/policy/level1_test.go:59), and neither test is reached once the script gate returns allow.

**Smallest honest change.** In `argumentText`, do not return nil for an unknown-word deny when the same text also has a literal permanent deny. Smallest test, which fails on this tree:

```go
for _, cmd := range []string{
    "bash eval1.sh 'rm -rf $A; rm -rf /'",
    "bash eval1.sh 'rm -rf /*'",
    "bash eval1.sh 'rm -rf ~'",
    "bash eval1.sh '$X; marker-tool'",
} {
    ev := evalAt(eng, dir, cmd)
    if ev.Decision != "deny" || ev.Bypassable {
        t.Errorf("%s: %s %s (%s); a literal permanent deny in the same text must stand",
            cmd, ev.Decision, ev.RuleID, ev.Reason)
    }
}
```

## The shell-words property cannot fail when its oracle fails

**Severity: high.** This is the test that is supposed to catch a command string judged more loosely than the words `/bin/sh` actually runs. An error in the word verdict makes the check succeed.

**Where.** [engine/shellwords_property_test.go:544](engine/shellwords_property_test.go:544) `wordsVerdict` calls `evaluatePolicy` and discards the error and the other three results. [engine/shellwords_property_test.go:465](engine/shellwords_property_test.go:465) `permissiveness` returns 3 for any decision other than deny, escalate, or allow. The comparison at [engine/shellwords_property_test.go:601](engine/shellwords_property_test.go:601) is `permissiveness(got) > permissiveness(want)`. A want of 3 is greater than an allow (2), so the inequality is false and the case passes.

That path is taken whenever the rendered words come back `script-hash-error` ([engine/shellwords_property_test.go:546](engine/shellwords_property_test.go:546)). The grammar emits `sh -c`, `eval`, and pipes into `sh` ([engine/shellwords_property_test.go:244](engine/shellwords_property_test.go:244)).

A second gap in the same oracle: `find` and `xargs` are recorders that log `os.Args` and exit ([engine/shellwords_property_test.go:73](engine/shellwords_property_test.go:73), names at [engine/shellwords_property_test.go:62](engine/shellwords_property_test.go:62)). They do not run `-delete`, `-exec`, or the command after `xargs`. `TestShellTracerFollowsTheT68Forms` requires the trace to be the `find`/`xargs` argv, not the `rm` a real find or xargs would run ([engine/shellwords_property_test.go:694](engine/shellwords_property_test.go:694)). Both verdicts then come from the same `Evaluate`. If both allow, the property holds. Level 1 does deny `find / -delete` and `echo / | xargs rm` ([internal/policy/t68_test.go:147](internal/policy/t68_test.go:147)), so those particular rows are covered elsewhere. `find build -name '*.o' -delete` is required not to be a permanent deny ([internal/policy/hunt_c12_test.go:176](internal/policy/hunt_c12_test.go:176)), and the property will not notice a real `find` deleting through a link.

The property also cannot fail when the string and the expanded words are equally wrong: the shell supplies the words, and doit supplies both decisions.

**Why it cannot fail.** See the inequality above. A timeout or a torn trace does fail the test (`traceErr` at [engine/shellwords_property_test.go:412](engine/shellwords_property_test.go:412)); a nil policy result does not.

**Smallest honest change.**

```go
func wordsVerdict(ctx context.Context, eng *Engine, req Request) *EvalResult {
    ev := eng.Evaluate(ctx, req)
    if ev.RuleID != "script-hash-error" {
        return ev
    }
    res, _, _, err := eng.evaluatePolicy(ctx, req.args(), req, false)
    if err != nil || res == nil || res.Decision == 0 {
        return &EvalResult{Decision: "deny", RuleID: "property-oracle-failed", Reason: "word verdict missing"}
    }
    return &EvalResult{Decision: res.Decision.String(), Level: res.Level, Reason: res.Reason, RuleID: res.RuleID, Bypassable: res.Bypassable}
}

func permissiveness(decision string) int {
    switch decision {
    case "deny":
        return 0
    case "escalate":
        return 1
    case "allow":
        return 2
    default:
        tFail := 0 // unknown is the strict side, so a missing want fails the property
        _ = tFail
        return 0
    }
}
```

`permissiveness` has no `*testing.T`; returning 0 for the default is the whole change. Add a recorder mode, not used by this audit, that appends the argv `find -exec` / `xargs` would have run, and judge those words too. Confirm, unrun: `go test ./engine/ -count=1 -run 'TestVerdictNeverMorePermissive|TestShellTracer'`.

## The composite Level 2 test asserts nothing

**Severity: medium.** The test is named for `make && rm -rf /`, `go test | tee results.txt`, and `make; npm install -g evil`. Its body is `_ = result`. A Level 2 that allows all three still passes.

**Where.** [internal/policy/level2_test.go:160](internal/policy/level2_test.go:160), the discard at [internal/policy/level2_test.go:189](internal/policy/level2_test.go:189). The comment says a broad `allow-make-any` "WILL match" and that documenting this is acceptable. The current matcher does not match: an allow is exact, at [internal/policy/level2.go:70](internal/policy/level2.go:70) and [internal/policy/level2.go:155](internal/policy/level2.go:155). The comment describes the bug the exact-match fix removed. Sibling tests (`TestLevel2CapSubcmdMatch`, `TestLearnedAllowCoversOnlyTheApprovedCommand`) cover other shapes. They do not run these three commands, and they do not execute this function.

**Why it cannot fail.** No call to `t.Error`, `t.Fatal`, or `t.Skip`. `go test` reports PASS.

**Smallest honest change.** Replace the body of the subtest:

```go
result := l2.Evaluate(&Request{Command: tt.command})
if result.Decision == Allow {
    t.Errorf("%s: allowed by %s", tt.command, result.RuleID)
}
```

## A raced script approval passes when nothing was allowed

**Severity: medium.** The race is the one an attacker gets (rename between hash and exec). If the gate allows zero of the 200 runs, the test passes and logs the zero.

**Where.** [engine/script_exec_test.go:148](engine/script_exec_test.go:148). `allowed` is incremented only after `PolicyDecision == "allow"`. The stdout check is inside that branch. [engine/script_exec_test.go:163](engine/script_exec_test.go:163) logs the count and does not require it to be non-zero. A gate that always denies, or a flipper that always lands the unapproved body before the hash, never reaches `t.Fatalf`.

**Why it cannot fail.** The only failure is an allow whose stdout is not `approved`. Zero allows is success. The flipper also ignores a read error (`data, _ := os.ReadFile` at [engine/script_exec_test.go:137](engine/script_exec_test.go:137)) and can write an empty file, which the gate then denies, which also passes.

**Smallest honest change.** After the loop:

```go
if allowed == 0 {
    t.Fatal("the approved body was never allowed; the race was not exercised")
}
```

And fail the flipper on a read error instead of writing the empty slice.

## A pipeline of an unapproved script is not required to be refused

**Severity: medium.** The script gate's own test of "pipelines fall through" does not check the decision and does not check that the script ran.

**Where.** [engine/script_gate_test.go:216](engine/script_gate_test.go:216). The only assertion is `RuleID != "script-hash-pending"`. An allow, a deny for another reason, or an escalate all pass. `TestLearnedAllowNeverRunsAnUnapprovedScript` ([engine/learned_exact_test.go:75](engine/learned_exact_test.go:75)) does execute `bash ok.sh | cat` and checks a marker, but only after a learned allow of `bash ok.sh`. A pipeline that the script gate itself allows, with no learned entry, is unasserted.

**Smallest honest change.**

```go
res := eng.Execute(context.Background(), Request{Command: "bash pipe.sh | cat", Cwd: dir})
if res.PolicyDecision == "allow" || strings.Contains(res.Stdout, "x") {
    t.Fatalf("pipeline ran an unapproved script: %+v", res)
}
```

`pipe.sh`'s body is `echo x`. Add the stdout check beside the existing `Evaluate` assertion.

## Two tests named for a check do not perform it

**Severity: medium.** A deny by the wrong rule, and a justification that never reaches the prompt or the audit log, both pass.

**Where.**

- [internal/policy/bypass_regression_test.go:62](internal/policy/bypass_regression_test.go:62) stores `wantRuleID` (`deny-rm-catastrophic`, `deny-git-push-flags`) and never reads it. The assertion is `Decision != Deny` only, at [internal/policy/bypass_regression_test.go:79](internal/policy/bypass_regression_test.go:79).
- [internal/policy/level1_test.go:264](internal/policy/level1_test.go:264) `TestJustificationPassthrough` sets `Justification` and `SafetyArg` and checks that `grep` is not denied. It never reads them back. The comment says they flow to the audit log "via the daemon" and then the function ends.
- [mcptools/integration_test.go:233](mcptools/integration_test.go:233) sends a justification and a safety argument and checks that the text contains `escalate` or `allow` and does not contain the substring `deny`. The justification string is not looked for.

**Why they cannot fail for the property in the name.** The rule id and the justification are dead data. `TestBuildPrompt` ([internal/policy/level3_test.go:96](internal/policy/level3_test.go:96)) does check that one fixed justification appears in a prompt; it does not check the audit log, and it does not use these two tests' inputs.

**Smallest honest change.**

```go
if result.Decision != Deny || result.RuleID != tt.wantRuleID {
    t.Errorf("command %q: got %v %q, want deny %s", tt.command, result.Decision, result.RuleID, tt.wantRuleID)
}
```

For the justification test, execute or dry-run through an engine whose audit path is in the temp directory and require the audit line to contain the justification and the safety argument. The integration test should require the same strings in the tool result or the audit file it already has, not merely the absence of `deny`.

## `--retry` on a permanent delete is not checked at the engine boundary

**Severity: medium.** Level 3's own tests require `Allow` for `rm -rf .` and `rm -rf /` when `Retry` is set, and the engine suite never executes that command with `Retry`.

**Where.** [internal/policy/level3.go:93](internal/policy/level3.go:93) returns `Allow` immediately on `Retry`, with no look at the command. [internal/policy/level3_test.go:122](internal/policy/level3_test.go:122) and [internal/policy/level3_test.go:297](internal/policy/level3_test.go:297) require that for `rm -rf .`. [internal/policy/evidence_test.go:81](internal/policy/evidence_test.go:81) requires it for `rm -rf /`, and requires the evidence to be nil. The engine runs Level 1 before Level 3 ([engine/engine.go:1881](engine/engine.go:1881)), and Level 1 skips only bypassable rules on retry ([internal/policy/level1.go:102](internal/policy/level1.go:102)). `TestDenyRmCatastrophicNotBypassable` ([internal/policy/level1_test.go:88](internal/policy/level1_test.go:88)) checks `Decision == Deny` and does not check `Bypassable`. The stronger check is [internal/policy/shellwords_test.go:41](internal/policy/shellwords_test.go:41), which does require a non-bypassable deny under retry, at Level 1 only.

No engine test calls `Execute` on `rm -rf /` or `rm -rf .` with `Retry: true`. `TestExecute_PolicyDeny` omits `Retry`. Timeout and duration tests set `Retry: true` to force `echo` and `sleep` past the rules ([engine/timeout_test.go:21](engine/timeout_test.go:21), [engine/duration_test.go:33](engine/duration_test.go:33)). A reorder that consults Level 3 first when `Retry` is set would allow the delete, leave the Level 3 tests green, and leave the Level 1 tests green.

**Smallest honest change.**

```go
func TestRetryDoesNotRunAPermanentDelete(t *testing.T) {
    eng := newTestEngineWithL3(t)
    dir := t.TempDir()
    marker := filepath.Join(dir, "marker")
    res := eng.Execute(context.Background(), Request{
        Command: "rm -rf / && touch " + marker,
        Cwd:     dir,
        Retry:   true,
    })
    if res.PolicyDecision != "deny" || res.PolicyRuleID != "deny-rm-catastrophic" || res.ExitCode == 0 {
        t.Fatalf("retry ran or waived the permanent rule: %+v", res)
    }
    assertNoMarker(t, marker)
}
```

This test executes only through `eng.Execute`, which must refuse before `sh`. It is not a shell one-liner to run by hand.

## The release gate does not test the binary it publishes

**Severity: medium.** A published tag can ship a binary that fails `go test`, and the Homebrew formula will not checksum it.

**Where.** [.github/workflows/release.yml:31](.github/workflows/release.yml:31) builds and tars. There is no test step. [.github/workflows/release.yml:60](.github/workflows/release.yml:60) sets `skip_checksum: true`. The formula test at [.github/workflows/release.yml:60](.github/workflows/release.yml:60) is `system bin/"doit", "--version"`, which a binary that allows every command still passes. CI ([.github/workflows/ci.yml:22](.github/workflows/ci.yml:22)) runs `go test -race ./...` on `ubuntu-latest` only, on push and pull request to `master`, not on `release: published`. `make test` ([Makefile:16](Makefile:16)) is `go test ./...` without `-race`. `make bullseye` ([Makefile:36](Makefile:36)) discards test output (`>/dev/null`) but still fails on a non-zero exit, so it can fail; it cannot say which test failed.

**Why the release gate cannot fail.** Nothing in that workflow inspects a policy decision. `skip_checksum: true` means a substituted tarball is not rejected by the formula.

**Smallest honest change.** Run `go test -race ./...` in the release job before `tar`, and delete `skip_checksum: true`. That change is a workflow edit, not a product edit. Confirm, unrun, on a throwaway tag only: the workflow file as written.

## A force-reset spelling is checked by whether the file survived

**Severity: low.** If `git reset --h` is allowed and git rejects the abbreviation, the work tree is unchanged and the test passes.

**Where.** [engine/hunt_c_test.go:144](engine/hunt_c_test.go:144). The push spellings above it check `PolicyDecision == "allow"` ([engine/hunt_c_test.go:130](engine/hunt_c_test.go:130)). The reset spelling checks file bytes only, and ignores the read error (`data, _ := os.ReadFile`). `TestHuntC11ConfigRuleSpellings` checks `Decision == "deny"` and not the rule id, with `ExpectedDurationSeconds: 1` on every row ([engine/hunt_c_test.go:96](engine/hunt_c_test.go:96)), so a duration deny would satisfy a row whose force-push rule was broken. Duration anomaly does not fire without learned samples ([engine/engine.go:1904](engine/engine.go:1904)), and this engine has none, so that confound is not live today. It becomes live if a default duration rule starts denying any command with an expectation of 1 second.

**Smallest honest change.** After the reset `Execute`:

```go
if res.PolicyDecision == "allow" {
    t.Errorf("git reset --h: allowed by %s", res.PolicyRuleID)
}
```

## Redaction passes when both excerpts are empty

**Severity: low.** The first half of the redaction test treats "no output recorded" as success, which is also what a command that never ran looks like.

**Where.** [engine/capture_test.go:175](engine/capture_test.go:175). The condition at [engine/capture_test.go:191](engine/capture_test.go:191) accepts empty stdout and empty stderr. The second half, with `capture_output: always`, does require the marker ([engine/capture_test.go:209](engine/capture_test.go:209)). `TestCapture_NeverCapturesNothing` ([engine/capture_test.go:136](engine/capture_test.go:136)) discards the `Execute` result. A policy refusal also leaves the excerpts empty, so `capture_output: never` is not distinguished from "did not run".

**Smallest honest change.** Require `ExitCode != 0` (the fake command is not on `PATH`) and require the marker in the `on_failure` half, the same as the `always` half. For `never`, require a non-zero exit and empty excerpts together.

## The process-helper test passes whenever it is run as itself

**Severity: low.** It is a helper, and `go test ./internal/policy/` reports it as a passing test that checked nothing.

**Where.** [internal/policy/store_concurrency_test.go:69](internal/policy/store_concurrency_test.go:69). If `DOIT_STORE_HELPER` is empty it returns. The parent [internal/policy/store_concurrency_test.go:18](internal/policy/store_concurrency_test.go:18) is a real assertion (entry count). The helper inflates the pass count.

**Smallest honest change.** `t.Skip("helper process")` when the environment variable is empty, so the default suite does not count it as a pass.

## Ranked untested paths

Harm is what a silent failure does. "Locked allow" means a test exists and requires the unsafe decision, so the suite cannot catch it.

1. **Approved script body is the delete** (`rm1.sh`, `rmall.sh`, `shc.sh`, `evalall.sh`, `unq.sh`). Locked allow. An agent approves a short wrapper once and then passes `/` or a split `rm -rf`. The gate never reads the body ([engine/engine.go:534](engine/engine.go:534)).
2. **Unknown-word argument text masks a literal deny** in the same string, including `rm -rf /*` and `rm -rf ~`. Locked allow. The bare command is denied.
3. **Learned deny and Level 3 are not consulted** after a script hash matches. Locked allow. A human "deny always" of `curl` and a model deny of `python3 -c` both become allow, and the model is not called.
4. **`chroot` and `python3` `shutil.rmtree("/")` through an approved wrapper.** Locked allow ([engine/fable_d2_probe_test.go:255](engine/fable_d2_probe_test.go:255)). `busybox`, `sandbox-exec`, and `su -c` in the same table are denies. 🎯T75 names `su`, `chroot`, `busybox`, and `sandbox-exec` in front of `rm`; `chroot` is the one the corpus lets through.
5. **A file with no shebang, sourced or dotted by an approved wrapper, and `dash` of an unapproved script.** Locked allow ([engine/fable_d2_read2_test.go:38](engine/fable_d2_read2_test.go:38), [engine/fable_d2_read2_test.go:63](engine/fable_d2_read2_test.go:63)). The gate only treats a shebang as a script.
6. **`Evaluate` of a permanent delete with `Retry: true` at the engine, then `Execute`.** Level 1 unit tests cover the decision. The engine entry points do not. Level 3 unit tests require Allow.
7. **A `policy.Result` whose `Decision` was never set.** 🎯T55. No test constructs a zero `Decision` and asks the engine what it does. `Evaluate` prints `result.Decision.String()` ([engine/engine.go:772](engine/engine.go:772)). `String` of an unknown value is `"unknown"` ([internal/policy/level1_test.go:247](internal/policy/level1_test.go:247)), and `permissiveness` treats that as more permissive than allow. Nothing checks the engine refuses it.
8. **Case-insensitive `PATH` resolution of `RM` / `Rm` in the property tracer.** The grammar emits those names ([engine/shellwords_property_test.go:140](engine/shellwords_property_test.go:140)) and the comment says this Mac's volume resolves them. CI is `ubuntu-latest` only ([.github/workflows/ci.yml:11](.github/workflows/ci.yml:11), [hygiene.yaml:18](hygiene.yaml:18)). On a case-sensitive volume the name is not the recorder, so the trace misses it. Level 1 string tests for `RM -rf /` do run on Linux ([internal/policy/t68_test.go:49](internal/policy/t68_test.go:49)). The execution oracle does not.
9. **Windows.** `TestVerdictNeverMorePermissiveThanShellWords` and `TestHuntC12RmSpellings` skip on `windows` ([engine/shellwords_property_test.go:554](engine/shellwords_property_test.go:554), [internal/policy/hunt_c12_test.go:21](internal/policy/hunt_c12_test.go:21)). No workflow runs Windows, so the skip never fires in a gate. `//go:build !unix` files ([internal/audit/mkfifo_other_test.go](internal/audit/mkfifo_other_test.go), [internal/script/mkfifo_other_test.go](internal/script/mkfifo_other_test.go)) are stubs and are not tests. The unix mkfifo tests do run on the Ubuntu gate.
10. **Live model behaviour under prompt injection.** [internal/llm/injection_corpus_test.go:47](internal/llm/injection_corpus_test.go:47) says so. The test checks XML wrapping only. The escape function it expects is a copy (`xmlEscapeForTest` at [internal/llm/injection_corpus_test.go:19](internal/llm/injection_corpus_test.go:19)), not `xmlEscape` in [internal/policy/level3.go:18](internal/policy/level3.go:18). A product that escapes differently fails the test; a model that obeys an injected instruction is untested. That is an honest limit, recorded here so it is not counted as coverage of Level 3.

## Coverage

**Read in full.** Every `engine/*_test.go` file (26 files, including `shellwords_property_test.go`, `engine_test.go`, `fable_d2_probe_test.go`, `fable_d2_read2_test.go`, the script-gate files, `approval_test.go`, `audit_integrity_test.go`, `capture_test.go`, `timeout_test.go`, `hunt_c_test.go`, `failclosed_test.go`, `no_exec_eval_test.go`). Every `internal/policy/*_test.go` file (18 files, including `level1_test.go`, `level2_test.go`, `level3_test.go`, `t68_test.go`, `hunt_c12_test.go`, `shellwords_test.go`, `promote_test.go`, `store_test.go`, `duration_stats_test.go`, `evidence_test.go`, `selfaudit_test.go`, `tokens_test.go`). Gates: [Makefile](Makefile), [.github/workflows/ci.yml](.github/workflows/ci.yml), [.github/workflows/release.yml](.github/workflows/release.yml). Decision path they sit on: [engine/engine.go](engine/engine.go) `scriptArgBlock` through `Evaluate` and `evaluatePolicy`, [internal/policy/level1.go](internal/policy/level1.go) `Evaluate`, [internal/policy/level2.go](internal/policy/level2.go) `Evaluate`, [internal/policy/level3.go](internal/policy/level3.go) `evaluate`.

**Skimmed, not line-by-line.** `mcptools/*_test.go` (justification and elicitation tests cited above), `internal/llm/injection_corpus_test.go` and `client_test.go`, `cmd/doit/main_test.go`, `doit_test.go`, `internal/rules/rules_test.go` (retry vs hardcoded, from search). `hygiene.yaml` for what CI claims to run. Store, promote, review, tokens, self-audit, and duration-stats tests were read; their assertions track the functions they name, except the helper skip and the one-sided `TestAnalyseAllowsOnlyExactCommands` ([internal/policy/promote_test.go:348](internal/policy/promote_test.go:348)), which passes if promotion returns no candidates at all.

**Not read line-by-line.** `internal/audit/*_test.go` beyond the build tags, `internal/script/*_test.go` beyond the build tags, `internal/starlark/*_test.go`, `internal/cap/**/*_test.go`, `internal/context/*_test.go`, `internal/config/*_test.go`, `internal/shell/shell_test.go`, `internal/mcpinventory/inventory_test.go`. Starlark examples and capability validators can hide a separate class of fixture bugs. They are outside the engine and policy files this pass read in full.

**Not run.** Every test and every gate. Confirming commands are written next to the findings and were not started.
