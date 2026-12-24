package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/PdYrust/RayLimit/internal/discovery"
	"github.com/PdYrust/RayLimit/internal/tc"
	"github.com/PdYrust/RayLimit/internal/xraytest"
)

// The tests in this file drive the real `limit` and `discover` commands
// against a real Xray-core process, so the whole path is exercised end to
// end: process discovery through /proc, config reading, the xray stats API,
// and plan construction. They run in dry-run only and route every tc call
// to a recording stub, so no host tc command is ever executed.

// quietTCRunner answers tc read commands with empty output, modelling a
// device with no shaping state, and records every command it was asked to run.
type quietTCRunner struct {
	commands []tc.Command
}

func (q *quietTCRunner) Run(_ context.Context, command tc.Command) (tc.Result, error) {
	q.commands = append(q.commands, command)
	return tc.Result{Step: "stub", Command: command, Stdout: "[]"}, nil
}

func liveLimitApp(t *testing.T, runtime *xraytest.Runtime) (App, *quietTCRunner) {
	t.Helper()

	runner := &quietTCRunner{}
	app := NewApp(nil)
	app.overrides.xrayBinary = runtime.Binary
	app.tcRunner = runner
	return app, runner
}

func runLimitJSON(t *testing.T, app App, args ...string) (limitReport, string, int) {
	t.Helper()

	var stdout, stderr bytes.Buffer
	code := app.Run(append([]string{"limit", "--format", "json"}, args...), &stdout, &stderr)
	var report limitReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("decode limit report: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}
	return report, stderr.String(), code
}

func perIPArgs(runtime *xraytest.Runtime) []string {
	return []string{
		"--pid", strconv.Itoa(runtime.PID),
		"--ip", "all", "--ip-aggregation", "per_ip",
		"--device", "lo", "--direction", "upload", "--rate", "1024",
	}
}

func TestLiveLimitPerIPExpandsToTheRealOnlineClient(t *testing.T) {
	runtime := xraytest.Start(t, xraytest.Options{
		StatsUserOnline: true,
		Accounts:        []xraytest.Account{{User: "alice", Pass: "pw-a"}},
	})

	runtime.Connect(t, xraytest.Account{User: "alice", Pass: "pw-a"}, "127.0.0.2")
	runtime.WaitOnline(t, "alice")

	app, runner := liveLimitApp(t, runtime)
	report, stderr, code := runLimitJSON(t, app, perIPArgs(runtime)...)

	if code != 0 {
		t.Fatalf("exit code = %d, want 0\nstderr:\n%s", code, stderr)
	}
	expansion := report.PerIPExpansion
	if expansion == nil {
		t.Fatalf("expected a per_ip expansion in the report:\n%s", reportJSON(t, report))
	}
	if expansion.State != discovery.SessionEvidenceStateAvailable {
		t.Fatalf("evidence state = %q, want %q", expansion.State, discovery.SessionEvidenceStateAvailable)
	}
	if !slices.Equal(expansion.ClientIPs, []string{"127.0.0.2"}) {
		t.Fatalf("client IPs = %q, want [127.0.0.2]", expansion.ClientIPs)
	}
	if !expansion.hasPlan() {
		t.Fatalf("expected a concrete plan for the live client:\n%s", reportJSON(t, report))
	}
	for _, command := range runner.commands {
		if len(command.Path) == 0 || slices.Contains(command.Args, "add") || slices.Contains(command.Args, "replace") || slices.Contains(command.Args, "del") {
			t.Fatalf("dry-run issued a mutating tc command: %+v", command)
		}
	}
}

func TestLiveLimitPerIPWithNobodyOnlineIsNotAnError(t *testing.T) {
	runtime := xraytest.Start(t, xraytest.Options{
		StatsUserOnline: true,
		Accounts:        []xraytest.Account{{User: "alice", Pass: "pw-a"}},
	})

	app, _ := liveLimitApp(t, runtime)
	report, stderr, code := runLimitJSON(t, app, perIPArgs(runtime)...)

	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (nobody online is not a failure)\nstderr:\n%s", code, stderr)
	}
	if report.PerIPExpansion == nil || report.PerIPExpansion.State != discovery.SessionEvidenceStateNoSessions {
		t.Fatalf("expected no_sessions, got:\n%s", reportJSON(t, report))
	}
}

func TestLiveDiscoverFindsTheRuntimeThroughProc(t *testing.T) {
	runtime := xraytest.Start(t, xraytest.Options{StatsUserOnline: true})

	// No --pid here: the real host provider must find the process on its own.
	var stdout, stderr bytes.Buffer
	code := NewApp(nil).Run([]string{"discover", "--format", "json"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("discover exit code = %d\nstderr:\n%s", code, stderr.String())
	}
	var discovered struct {
		Targets []struct {
			HostProcess struct {
				PID            int    `json:"pid"`
				ExecutablePath string `json:"executable_path"`
			} `json:"host_process"`
		} `json:"targets"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &discovered); err != nil {
		t.Fatalf("decode discover output: %v\n%s", err, stdout.String())
	}
	for _, target := range discovered.Targets {
		if target.HostProcess.PID == runtime.PID {
			if target.HostProcess.ExecutablePath != runtime.Binary {
				t.Fatalf("executable path = %q, want %q", target.HostProcess.ExecutablePath, runtime.Binary)
			}
			return
		}
	}
	t.Fatalf("discover did not report the real xray process (pid %d) among %+v", runtime.PID, discovered.Targets)
}

func reportJSON(t *testing.T, report limitReport) string {
	t.Helper()

	body, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		t.Fatalf("encode report: %v", err)
	}
	return string(body)
}

// A connected, transferring client that Xray does not count as online is the
// most confusing per_ip outcome there is: the run succeeds, exits 0, and
// reports no_sessions. That is what vanilla Xray does while
// policy.statsUserOnline is off. The report must then name the setting, and it
// must not cry wolf when tracking works and the client is simply gone.
func TestLiveLimitPerIPNamesThePolicyWhenXrayDoesNotTrackOnlineUsers(t *testing.T) {
	runtime := xraytest.Start(t, xraytest.Options{StatsUserOnline: false})
	client := runtime.Connect(t, xraytest.Account{User: "alice", Pass: "pw-a"}, "127.0.0.2")
	defer client.Close()
	app, _ := liveLimitApp(t, runtime)

	var stdout, stderr bytes.Buffer
	if code := app.Run(append([]string{"limit"}, perIPArgs(runtime)...), &stdout, &stderr); code != 0 {
		t.Fatalf("a per_ip run with no sessions is a successful no-op, got exit %d: %s", code, stderr.String())
	}
	text := stdout.String()
	for _, want := range []string{"no_sessions", "statsUserOnline", "policy"} {
		if !strings.Contains(text, want) {
			t.Fatalf("with a client connected but untracked, the report must name %q so the operator knows what to turn on; got:\n%s", want, text)
		}
	}
}

// With tracking on and the same client connected, the run expands to the real
// client IP and the policy hint is absent: the note must not fire when Xray
// is configured correctly.
func TestLiveLimitPerIPHintIsSilentWhenTrackingWorks(t *testing.T) {
	runtime := xraytest.Start(t, xraytest.Options{StatsUserOnline: true})
	client := runtime.Connect(t, xraytest.Account{User: "alice", Pass: "pw-a"}, "127.0.0.2")
	defer client.Close()
	runtime.WaitOnline(t, "alice")
	app, _ := liveLimitApp(t, runtime)

	var stdout, stderr bytes.Buffer
	if code := app.Run(append([]string{"limit"}, perIPArgs(runtime)...), &stdout, &stderr); code != 0 {
		t.Fatalf("limit exited %d: %s", code, stderr.String())
	}
	text := stdout.String()
	if !strings.Contains(text, "127.0.0.2") {
		t.Fatalf("expected the run to expand to the connected client's IP, got:\n%s", text)
	}
	if strings.Contains(text, "statsUserOnline") {
		t.Fatalf("the policy hint must not appear when tracking works:\n%s", text)
	}
}
