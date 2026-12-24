package tc

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/PdYrust/RayLimit/internal/limiter"
	"github.com/PdYrust/RayLimit/internal/policy"
	"github.com/PdYrust/RayLimit/internal/privilege"
)

type fakeRunner struct {
	commands []Command
	result   Result
	err      error
}

func (r *fakeRunner) Run(_ context.Context, command Command) (Result, error) {
	r.commands = append(r.commands, command)

	result := r.result
	result.Command = command

	return result, r.err
}

func testPlan(t *testing.T) Plan {
	t.Helper()

	desired := testDesiredState(t, policy.TargetKindOutbound, 2048, 0)
	action := limiter.Action{
		Kind:    limiter.ActionInspect,
		Subject: desired.Subject,
	}

	plan, err := (Planner{}).Plan(action, Scope{
		Device:    "eth0",
		Direction: DirectionUpload,
	})
	if err != nil {
		t.Fatalf("expected inspect plan to succeed, got %v", err)
	}

	return plan
}

func TestExecutorExecuteDryRunSkipsRunner(t *testing.T) {
	plan := testPlan(t)
	runner := &fakeRunner{}

	results, err := (Executor{
		Runner: runner,
		DryRun: true,
		privilegeStatus: func() privilege.Status {
			return privilege.Status{EUID: 1000}
		},
	}).Execute(context.Background(), plan)
	if err != nil {
		t.Fatalf("expected dry-run execution to succeed, got %v", err)
	}

	if len(runner.commands) != 0 {
		t.Fatalf("expected dry-run execution to avoid runner calls, got %#v", runner.commands)
	}
	if len(results) != len(plan.Steps) {
		t.Fatalf("expected one result per planned step, got %#v", results)
	}
	for _, result := range results {
		if !result.Skipped {
			t.Fatalf("expected dry-run results to be marked skipped, got %#v", results)
		}
	}
}

func TestExecutorExecuteUsesRunnerSequentially(t *testing.T) {
	plan := testPlan(t)
	runner := &fakeRunner{}

	results, err := (Executor{
		Runner: runner,
		privilegeStatus: func() privilege.Status {
			return privilege.Status{EUID: 0, IsRoot: true}
		},
	}).Execute(context.Background(), plan)
	if err != nil {
		t.Fatalf("expected execution to succeed, got %v", err)
	}

	if len(runner.commands) != len(plan.Steps) {
		t.Fatalf("expected runner to receive every step, got %#v", runner.commands)
	}
	if len(results) != len(plan.Steps) {
		t.Fatalf("expected one result per executed step, got %#v", results)
	}
	if results[0].Step != plan.Steps[0].Name || results[len(results)-1].Step != plan.Steps[len(plan.Steps)-1].Name {
		t.Fatalf("expected execution results to preserve step names, got %#v", results)
	}
}

func TestExecutorExecuteRejectsNonRootExecution(t *testing.T) {
	plan := testPlan(t)
	runner := &fakeRunner{}

	_, err := (Executor{
		Runner: runner,
		privilegeStatus: func() privilege.Status {
			return privilege.Status{EUID: 1000}
		},
	}).Execute(context.Background(), plan)
	if err == nil {
		t.Fatal("expected non-root execution to fail")
	}

	var permissionError PermissionError
	if !errors.As(err, &permissionError) {
		t.Fatalf("expected permission error, got %v", err)
	}
	if len(runner.commands) != 0 {
		t.Fatalf("expected privilege failure to avoid runner calls, got %#v", runner.commands)
	}
}

func TestExecutorExecuteReportsRunnerFailure(t *testing.T) {
	plan := testPlan(t)
	runner := &fakeRunner{
		result: Result{
			Stdout:   "partial output",
			Stderr:   "permission denied",
			ExitCode: 1,
		},
		err: errors.New("command failed"),
	}

	results, err := (Executor{
		Runner: runner,
		privilegeStatus: func() privilege.Status {
			return privilege.Status{EUID: 0, IsRoot: true}
		},
	}).Execute(context.Background(), plan)
	if err == nil {
		t.Fatal("expected runner failure to be returned")
	}

	if len(results) != 1 {
		t.Fatalf("expected execution to stop at the first failing step, got %#v", results)
	}
	if results[0].Error != "command failed" {
		t.Fatalf("expected failing result to include the error string, got %#v", results[0])
	}
	if results[0].Step != plan.Steps[0].Name {
		t.Fatalf("expected failing result to keep the step name, got %#v", results[0])
	}
}

func TestExecutorExecuteRejectsInvalidPlan(t *testing.T) {
	_, err := (Executor{}).Execute(context.Background(), Plan{})
	if err == nil {
		t.Fatal("expected invalid plan to fail execution")
	}
}

// deleteFailingRunner answers each command through handler, like
// scriptedRunner, and fails the named step with a fixed stderr.
func deleteFailingRunner(stderrByStep map[string]string) *scriptedRunner {
	return &scriptedRunner{handler: func(command Command) (Result, error) {
		result := Result{}
		for stepName, stderr := range stderrByStep {
			if deleteStepName(command) == stepName {
				result.Stderr = stderr
				result.ExitCode = 2
				return result, errors.New("exit status 2")
			}
		}
		return result, nil
	}}
}

// deleteStepName derives a stable name for a delete command from its target
// preference or class id, so a fake can fail "the unlimited one" by name.
func deleteStepName(command Command) string {
	args := command.Args
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "pref" || args[i] == "classid" {
			return "delete-" + args[i+1]
		}
	}
	return ""
}

// `limit --ip <addr> --remove` deletes the attachments of both possible modes
// (unlimited and limit); whichever was never applied answers "not found". On
// iproute2 5.15 that first failure aborted the plan, so the filter that did
// exist stayed installed. An absent target is a completed delete.
func TestExecuteTreatsAbsentDeleteAsSkippedAndContinues(t *testing.T) {
	const notFound = "Error: Filter with specified priority/protocol not found.\nWe have an error talking to the kernel\n"
	runner := deleteFailingRunner(map[string]string{"delete-26": notFound})

	plan := testPlan(t)
	plan.Steps = []Step{
		{Name: "delete-unlimited", Command: Command{Path: "tc", Args: []string{"filter", "del", "dev", "lo", "pref", "26", "u32"}}},
		{Name: "delete-limit", Command: Command{Path: "tc", Args: []string{"filter", "del", "dev", "lo", "pref", "14883", "u32"}}},
	}
	results, err := NewExecutor(runner, false, func() privilege.Status { return privilege.Status{EUID: 0, IsRoot: true} }).Execute(context.Background(), plan)
	if err != nil {
		t.Fatalf("expected the plan to complete, got %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("expected both steps to be reported, got %#v", results)
	}
	if !results[0].Skipped || results[0].Error != "" {
		t.Fatalf("expected the absent filter to be reported as skipped, got %#v", results[0])
	}
	if results[0].Stderr != notFound {
		t.Fatalf("expected tc's stderr to be kept for the report, got %q", results[0].Stderr)
	}
	if results[1].Skipped || results[1].Error != "" {
		t.Fatalf("expected the existing filter to be deleted for real, got %#v", results[1])
	}
	if !runner.issued(func(c Command) bool { return slices.Contains(c.Args, "14883") }) {
		t.Fatalf("the second delete never ran; the limit would have stayed installed: %v", runner.commands)
	}
}

// The exemption is only for "not there". Any other delete failure, such as a
// permission problem, is still an error that stops the plan.
func TestExecuteStillFailsOnOtherDeleteErrors(t *testing.T) {
	runner := deleteFailingRunner(map[string]string{"delete-1": "RTNETLINK answers: Operation not permitted\n"})
	plan := testPlan(t)
	plan.Steps = []Step{
		{Name: "delete-limit", Command: Command{Path: "tc", Args: []string{"filter", "del", "dev", "lo", "pref", "1", "u32"}}},
	}

	if _, err := NewExecutor(runner, false, func() privilege.Status { return privilege.Status{EUID: 0, IsRoot: true} }).Execute(context.Background(), plan); err == nil {
		t.Fatal("expected a permission failure to fail the plan")
	}
}

// Apply steps are not covered: an apply that cannot find its parent is a real
// failure and must not be waved through.
func TestExecuteDoesNotTreatAbsentApplyAsDone(t *testing.T) {
	runner := &scriptedRunner{handler: func(Command) (Result, error) {
		return Result{Stderr: "RTNETLINK answers: No such file or directory\n", ExitCode: 2}, errors.New("exit status 2")
	}}
	plan := testPlan(t)
	plan.Steps = []Step{
		{Name: "upsert-class", Command: Command{Path: "tc", Args: []string{"class", "replace", "dev", "lo", "classid", "1:2", "htb"}}},
	}

	if _, err := NewExecutor(runner, false, func() privilege.Status { return privilege.Status{EUID: 0, IsRoot: true} }).Execute(context.Background(), plan); err == nil {
		t.Fatal("expected an apply failure to fail the plan")
	}
}

// A second limit on the same device finds the root qdisc already installed
// and tc answers "Exclusivity flag on". The executor re-inspects the device to
// confirm the qdisc is the managed one and skips the step. On iproute2 5.15
// that re-inspection used to parse tc's malformed filter JSON and fail, so
// the second limit was refused although nothing was wrong. It must read tc
// state the same way the inspector does, with the plain-text retry.
func TestExecuteSkipsExistingRootQDiscWhenTCJSONIsMalformed(t *testing.T) {
	const exclusivity = "Error: Exclusivity flag on, cannot modify.\n"
	runner := &scriptedRunner{handler: func(command Command) (Result, error) {
		args := strings.Join(command.Args, " ")
		switch {
		case strings.HasPrefix(args, "qdisc add"):
			return Result{Stderr: exclusivity, ExitCode: 2}, errors.New("exit status 2")
		case strings.HasPrefix(args, "-j qdisc show"):
			return Result{Stdout: `[{"kind":"htb","handle":"1:","root":true,"refcnt":2,"options":{"r2q":10,"default":"0"}}]`}, nil
		case strings.HasPrefix(args, "-j filter show"):
			// iproute2 5.15: starts like JSON, is not valid JSON.
			return Result{Stdout: iproute2_515_FilterJSON}, nil
		case strings.HasPrefix(args, "filter show"):
			return Result{Stdout: iproute2_515_FilterText}, nil
		default:
			return Result{Stdout: "[]"}, nil
		}
	}}
	plan := testPlan(t)
	plan.Steps = []Step{{Name: "ensure-root-qdisc", Command: Command{Path: "tc", Args: []string{"qdisc", "add", "dev", "lo", "root", "handle", "1:", "htb"}}}}

	results, err := NewExecutor(runner, false, func() privilege.Status { return privilege.Status{EUID: 0, IsRoot: true} }).Execute(context.Background(), plan)
	if err != nil {
		t.Fatalf("expected the existing root qdisc to be skipped, got %v", err)
	}
	if len(results) != 1 || !results[0].Skipped || results[0].Error != "" {
		t.Fatalf("expected one skipped result, got %#v", results)
	}
	// The malformed -j output must have been re-read in plain text.
	if !runner.issued(func(c Command) bool { return strings.Join(c.Args, " ") == "filter show dev lo" }) {
		t.Fatalf("expected a plain-text filter re-read, calls: %v", runner.commands)
	}
}
