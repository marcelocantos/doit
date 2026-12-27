// Copyright 2026 Marcelo Cantos
// SPDX-License-Identifier: Apache-2.0

package doit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// realExecution lists every test function that can start a real process,
// and why it may. A test that feeds commands to a guard, a deny or safe
// list or the engine does not belong here: it takes internal/testexec's
// Fake, which runs nothing. A new entry is for a test about execution
// itself, runs a fixed list of harmless commands, and never hands a real
// executor a path such as the root or a home directory.
var realExecution = map[string]string{
	"engine/engine_test.go:TestExecuteStreaming":                                   "cat of nothing",
	"engine/hunt_c_test.go:TestHuntC11LearnedAllowNeverForces":                     "git fixtures only; the commands under test go to a fake",
	"internal/audit/adversary_test.go:TestSeparateProcessesShareAndRotate":         "re-runs this test binary",
	"internal/script/args_test.go:TestScriptArgsMatchShell":                        "printf of each argument, from a fixed table",
	"internal/script/review_args_test.go:TestReviewArgumentEdges":                  "printf of each argument, from a fixed table",
	"cmd/doit/main_test.go:TestServerUsesStartupDirectory":                         "re-runs this test binary as the server; dry runs only",
	"engine/capture_test.go:TestCapture_AlwaysCapturesSuccess":                     "echo, output capture",
	"engine/capture_test.go:TestCapture_DefaultNoExcerptOnSuccess":                 "echo, output capture",
	"engine/capture_test.go:TestCapture_FailedCommandProducesExcerpts":             "echo and exit, output capture",
	"engine/capture_test.go:TestCapture_NeverCapturesNothing":                      "echo and exit, output capture",
	"engine/capture_test.go:TestCapture_TruncationMarker":                          "echo, output capture",
	"engine/duration_test.go:TestEngine_LearnAndFlagAnomaly":                       "echo, real durations",
	"engine/engine_test.go:TestExecute_ArgsOnlyRequest":                            "cat of nothing",
	"engine/engine_test.go:TestExecute_ShellExec":                                  "cat of a fixture",
	"engine/engine_test.go:TestExecute_ShellExec_Env":                              "echo, environment",
	"engine/engine_test.go:TestExecute_ShellExec_ExitCode":                         "exit status",
	"engine/engine_test.go:TestExecute_ShellExec_Pipeline":                         "cat and grep of a fixture",
	"engine/engine_test.go:TestExecute_SimpleCommand":                              "cat of nothing",
	"engine/hunt_c_test.go:divergedClone":                                          "git on repositories the test creates",
	"engine/hunt_c_test.go:gitIn":                                                  "git on repositories the test creates",
	"engine/script_exec_test.go:TestApprovedScriptReadsSiblingThroughDollarZero":   "$0 as a real shell sets it",
	"engine/script_exec_test.go:TestDirectScriptKeepsShebangOptions":               "-e as a real shell applies it",
	"engine/script_gate_test.go:TestScriptGate_ExecuteRunsApprovedScript":          "echo script",
	"engine/script_interp_test.go:TestScriptGateResolvesOnlyRootOwnedInterpreters": "which shell really runs; echo scripts",
	"engine/shellwords_property_test.go:syntaxOK":                                  "sh -n runs nothing",
	"engine/shellwords_property_test.go:traceErr":                                  "contained by the operating system (see containment)",
	"engine/timeout_test.go:TestTimeout_AppliesToScriptHashPath":                   "sleep, killed",
	"engine/timeout_test.go:TestTimeout_AuditFlagsTimeout":                         "sleep, killed",
	"engine/timeout_test.go:TestTimeout_AuditRecordsExpectedAndActual":             "echo, real duration",
	"engine/timeout_test.go:TestTimeout_HappyPath":                                 "echo",
	"engine/timeout_test.go:TestTimeout_KillsRunawayProcess":                       "sleep, killed",
	"engine/timeout_test.go:TestTimeout_ZeroValueMeansNoTimeout":                   "echo",
	"internal/audit/adversary_test.go:TestKilledWriterLeavesTornTail":              "re-runs this test binary",
	"internal/audit/adversary_test.go:probeAppend":                                 "re-runs this test binary",
	"internal/cap/builtin/builtin_test.go:TestRunExternalNonZeroExit":              "sh -c 'exit 42'",
	"internal/cap/builtin/builtin_test.go:TestRunExternalSuccess":                  "echo",
	"internal/cap/builtin/builtin_test.go:TestRunExternalWithCwd":                  "pwd",
	"internal/cap/builtin/builtin_test.go:TestRunExternalWithEnv":                  "echo of a test variable",
	"internal/llm/client_test.go:TestPromptArgsConstruction":                       "echo in place of claude",
	"internal/llm/client_test.go:TestPromptEmptyResponse":                          "echo in place of claude",
	"internal/llm/client_test.go:TestPromptError":                                  "false in place of claude",
	"internal/llm/client_test.go:TestPromptSuccess":                                "echo in place of claude",
	"internal/llm/client_test.go:TestPromptTimeout":                                "sleep in place of claude",
	"internal/policy/store_concurrency_test.go:TestAppendEntriesAcrossProcesses":   "re-runs this test binary",
	"internal/script/args_test.go:runThroughGate":                                  "printf of each argument, from a fixed table",
	"internal/script/args_test.go:runThroughShell":                                 "printf of each argument, from a fixed table",
	"internal/script/review_args_test.go:TestReviewShellExpandsUngatedDollar":      "printf of a test variable",
	"internal/shell/shell_test.go:TestLiteralWordsMatchTheShell":                   "a shell function that prints its arguments",
	"mcptools/script_swap_test.go:TestScriptApprovalShowsAndRecordsArguments":      "printf of each argument",

	// safesh: every program goes through guardedOnly, which starts only
	// what the shell put inside the kernel guard, under a policy that
	// opens only the test's temporary folder.
	"internal/safesh/guard_test.go:guardedOnly":                                                 "starts only listed programs, only inside the kernel guard",
	"internal/safesh/guard_test.go:wipeHelper":                                                  "re-runs this test binary; removes only a stand-in home in the temporary folder",
	"internal/safesh/guard_test.go:TestMain":                                                    "the test binary as its own helper",
	"internal/safesh/guard_test.go:TestKernelMarksTheGuardAndNothingElse":                       "this test binary, which only tries to create two files that root alone could",
	"internal/safesh/guard_test.go:TestStrayRemovalSeveralProcessesDown":                        "this test binary, inside the guard, against a stand-in home",
	"internal/safesh/guard_test.go:TestStrayRemovalFromOutsideAnyProject":                       "this test binary, inside the guard, against a stand-in home",
	"internal/safesh/guard_test.go:TestGuardLimitsOrdinaryPrograms":                             "touch, cp, mv and xargs inside the guard, in the temporary folder",
	"internal/safesh/guard_test.go:TestKeptFolderTakesWritesAndRefusesRemovals":                 "touch, mv and xargs rm inside the guard, at files the test made in its temporary folder",
	"internal/safesh/guard_test.go:TestKernelKeepsGitObjectsAndTheWayToListedFolders":           "rm, mv and xargs inside the guard, at files the test made in its temporary folder",
	"internal/safesh/guard_test.go:TestKernelKeepsObjectsOfEveryRepositoryUnderAProjectsFolder": "rm inside the guard, at files the test made in its temporary folder",
	// safesh's real binary: a test build whose owner files are fixed to
	// the test's temporary folder and whose folder list opens one canary
	// folder there, so nothing it starts can write anywhere else.
	"cmd/safesh/main_test.go:TestLauncherStartsNothingOnAFault":                    "the launcher script, with stand-ins for safesh and claude that print one line",
	"cmd/safesh/e2e_test.go:newRig":                                                "go build of the test binary into the temporary folder",
	"cmd/safesh/e2e_test.go:runPrefix":                                             "the test build, whose policy opens only the canary folder",
	"cmd/safesh/e2e_test.go:TestTheRealBinaryUnderTheLauncherName":                 "shells, touch, ls, ln and xargs through the test build, in the canary folder",
	"cmd/safesh/e2e_test.go:TestARefusalInANestedShellIsTheCommandLinesOwn":        "shells and rm through the test build, at a kept file in the canary folder",
	"cmd/safesh/e2e_test.go:TestLauncherPrintsCheckWarnings":                       "the launcher script with a stand-in for claude that prints one line",
	"cmd/safesh/line_test.go:runToFile":                                            "the test build, output to a file in the canary folder",
	"cmd/safesh/line_test.go:TestASubstitutionsOutputIsCompleteWhenTheLineReturns": "sleep, tee and sed through the test build, in the canary folder",
	"cmd/safesh/line_test.go:TestWhatALineLeavesRunningIsFinished":                 "touch, sleep, cat, tee, tail and head through the test build, in the canary folder",
	"cmd/safesh/line_test.go:TestALoopIntoAClosedPipeEnds":                         "head through the test build, in the canary folder",
	"cmd/safesh/line_test.go:TestTheSecondProcessIsTheFirstsOwn":                   "touch and sleep through the test build; the refused write is aimed inside the test's temporary folder",
	"cmd/safesh/outlive_test.go:startLoops":                                        "loops of shells, touch, date, cat, perl and sleep through the test build, writing only into temporary folders the test made and granted",
	"cmd/safesh/outlive_test.go:TestARunningJobLosesAGrantThatRunsOut":             "go build of the test binary, then startLoops",
	"cmd/safesh/outlive_test.go:TestARunningJobLosesAGrantThatIsRevoked":           "go build of the test binary, startLoops, and its --revoke on the test's own grant files",
	"cmd/safesh/outlive_test.go:TestAPolicyThatStopsLoadingRefusesTheRest":         "a sleep loop through the test build, in the canary folder",
	"cmd/safesh/outlive_test.go:runIn":                                             "the test build, output to a file in the canary folder",
	"cmd/safesh/outlive_test.go:TestALateRefusalIsSaidByTheSessionsNextLine":       "echo and sleep through the test build; each refused write is aimed inside the test's temporary folder",
	"cmd/safesh/outlive_test.go:TestWorkLeftRunningIsLogged":                       "true and sleep through the test build, in the canary folder",
	"cmd/safesh/outlive_test.go:running":                                           "ps, reading one process the test's own line started",
	"cmd/safesh/outlive_test.go:TestBangIsAProcessIDAndKillTakesOne":               "sleep, cat, nohup, true and false through the test build, in the canary folder; kill is given only process IDs the test's own lines started",
	"cmd/safesh/outlive_test.go:TestALateRefusalCannotBeAimedAtAnotherSession":     "shells and sleep through the test build; each refused write is aimed inside the test's temporary folder",
	"cmd/safesh/outlive_test.go:TestAFolderListThatVanishesRefusesTheRest":         "a sleep loop through the test build; removes only the test's own folder list",
	"cmd/safesh/outlive_test.go:TestASaveThatIsNotAtomicDoesNotStopRunningWork":    "a sleep loop through the test build; rewrites and renames only the test's own owner files",
	"cmd/safesh/outlive_test.go:TestWorkThatHoldsNothingOfAnEndedGrantRunsOn":      "shells, sleep and touch through the test build, in temporary folders; --revoke on the test's own grant file",
	"cmd/safesh/outlive_test.go:TestKillReachesOnlyGroupsTheLineStarted":           "bash, sleep and perl; kill through the test build is aimed only at a group the test started and at its own line's job",
	"internal/safesh/bash_test.go:TestAgentShellMatchesBash":                       "a fixed table of scripts over harmless programs, under bash and inside the guard",
	"internal/safesh/bash_test.go:TestKnownGapsStillDiffer":                        "builtins only; guardedOnly with no program allowed",
}

// execHelpers start whatever their caller passes, so a call to one counts
// as starting a process.
var execHelpers = []string{"runExternal", "gitIn", "divergedClone", "runThroughGate", "runThroughShell", "probeAppend", "guardedOnly", "wipeHelper", "newRig", "runPrefix", "runToFile", "runIn", "running", "startLoops"}

// containedHelpers may be called freely: they cannot reach the machine.
var containedHelpers = []string{"syntaxOK", "traceErr"}

// processStarters are the standard library's ways to start a program.
var processStarters = map[string][]string{
	"os/exec": {"Command", "CommandContext", "Cmd"},
	"os":      {"StartProcess"},
	"syscall": {"Exec", "ForkExec", "StartProcess"},
	// The shell interpreter's own way to start a program.
	"mvdan.cc/sh/v3/interp":                           {"DefaultExecHandler"},
	"github.com/marcelocantos/doit/internal/testexec": {"Real"},
}

// The ratchet: the test functions that can reach a real executor are
// exactly the ones listed. It reads source, so it holds for tests this
// run skips or never compiles.
func TestOnlyListedTestsReachARealExecutor(t *testing.T) {
	found := map[string][]string{}
	fset := token.NewFileSet()
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && path != "." && strings.HasPrefix(d.Name(), ".") {
			return fs.SkipDir
		}
		if !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			return err
		}
		names := map[string]string{} // local name -> import path
		for _, imp := range file.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return err
			}
			if _, ok := processStarters[p]; !ok {
				continue
			}
			if imp.Name != nil {
				t.Errorf("%s: import %s under its own name, so this ratchet can see it", path, p)
			}
			names[p[strings.LastIndex(p, "/")+1:]] = p
		}
		for _, decl := range file.Decls {
			where := filepath.ToSlash(path) + ":"
			if fn, ok := decl.(*ast.FuncDecl); ok {
				where += fn.Name.Name
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				use := ""
				switch n := n.(type) {
				case *ast.SelectorExpr:
					if x, ok := n.X.(*ast.Ident); ok && slices.Contains(processStarters[names[x.Name]], n.Sel.Name) {
						// *exec.Cmd as a parameter type starts nothing.
						if n.Sel.Name != "Cmd" {
							use = x.Name + "." + n.Sel.Name
						}
					}
				case *ast.CompositeLit:
					if sel, ok := n.Type.(*ast.SelectorExpr); ok && sel.Sel.Name == "Cmd" {
						use = "exec.Cmd{}"
					}
				case *ast.CallExpr:
					switch fun := n.Fun.(type) {
					case *ast.Ident:
						if slices.Contains(execHelpers, fun.Name) {
							use = fun.Name
						}
					case *ast.SelectorExpr:
						// cmd.Run() and friends, on a command from anywhere.
						if len(n.Args) == 0 && slices.Contains([]string{"Run", "Output", "CombinedOutput"}, fun.Sel.Name) {
							use = "." + fun.Sel.Name + "()"
						}
					}
				case *ast.ParenExpr:
					// (*exec.Cmd).Run, handed over as a runner.
					if star, ok := n.X.(*ast.StarExpr); ok {
						if sel, ok := star.X.(*ast.SelectorExpr); ok && sel.Sel.Name == "Cmd" {
							use = "(*exec.Cmd)"
						}
					}
				}
				if use != "" {
					found[where] = append(found[where], use)
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, where := range slices.Sorted(maps.Keys(found)) {
		if realExecution[where] == "" {
			t.Errorf("%s can reach a real executor (%s): use testexec.New, which runs nothing, or list it in realExecution with the reason",
				where, strings.Join(found[where], ", "))
		}
	}
	for _, where := range slices.Sorted(maps.Keys(realExecution)) {
		name := where[strings.LastIndex(where, ":")+1:]
		if !strings.HasPrefix(name, "Test") && !slices.Contains(execHelpers, name) && !slices.Contains(containedHelpers, name) {
			t.Errorf("%s is a helper that starts processes: add it to execHelpers so its callers are listed too", where)
		}
		if found[where] == nil {
			t.Errorf("%s is listed in realExecution but starts nothing: remove the entry", where)
		}
	}
}
