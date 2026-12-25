package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PdYrust/RayLimit/internal/buildinfo"
	"github.com/PdYrust/RayLimit/internal/discovery"
)

func TestRunWithoutArgumentsShowsRootHelp(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode := Run(nil, &stdout, &stderr)

	if exitCode != 0 {
		t.Fatalf("expected exit code 0, got %d", exitCode)
	}

	if !strings.Contains(stdout.String(), "Usage:\n  raylimit <command> [arguments]") {
		t.Fatalf("expected root usage output, got %q", stdout.String())
	}

	for _, fragment := range []string{
		"RayLimit\nReconcile-aware traffic shaping for Xray runtimes on Linux.",
		"Core commands:",
		"  limit     Plan or execute a reconcile-aware traffic limit",
		"  discover  Discover Xray runtime targets",
		"  inspect   Inspect runtime metadata and API hints",
		"Information:",
		"  version   Show version, build, and project metadata",
		"Quick start:",
		"raylimit discover",
		"raylimit inspect --pid 4242",
		"raylimit limit --pid 4242 --ip 203.0.113.4 --device eth0 --direction upload --rate 1048576",
		"Project:",
		"creator     YrustPd",
		"https://github.com/PdYrust/RayLimit",
		"https://t.me/PdYrust",
	} {
		if !strings.Contains(stdout.String(), fragment) {
			t.Fatalf("expected root help output to contain %q, got %q", fragment, stdout.String())
		}
	}

	if stderr.Len() != 0 {
		t.Fatalf("expected no stderr output, got %q", stderr.String())
	}
}

func TestRunHelpFlagShowsRootHelp(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode := Run([]string{"--help"}, &stdout, &stderr)

	if exitCode != 0 {
		t.Fatalf("expected exit code 0, got %d", exitCode)
	}

	if !strings.Contains(stdout.String(), "Global options:") || !strings.Contains(stdout.String(), "Project:") {
		t.Fatalf("expected root help output, got %q", stdout.String())
	}

	if stderr.Len() != 0 {
		t.Fatalf("expected no stderr output, got %q", stderr.String())
	}
}

func TestRunHelpForVersionCommand(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode := Run([]string{"help", "version"}, &stdout, &stderr)

	if exitCode != 0 {
		t.Fatalf("expected exit code 0, got %d", exitCode)
	}

	if !strings.Contains(stdout.String(), "Usage:\n  raylimit version") {
		t.Fatalf("expected version command help, got %q", stdout.String())
	}

	if stderr.Len() != 0 {
		t.Fatalf("expected no stderr output, got %q", stderr.String())
	}
}

func TestRunVersionFlagPrintsSummary(t *testing.T) {
	t.Cleanup(func() {
		buildinfo.Version = "dev"
		buildinfo.Commit = "unknown"
		buildinfo.BuildTime = "unknown"
	})

	buildinfo.Version = "1.2.3"

	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode := Run([]string{"--version"}, &stdout, &stderr)

	if exitCode != 0 {
		t.Fatalf("expected exit code 0, got %d", exitCode)
	}

	if got := stdout.String(); got != "RayLimit 1.2.3\n" {
		t.Fatalf("unexpected version output: %q", got)
	}

	if stderr.Len() != 0 {
		t.Fatalf("expected no stderr output, got %q", stderr.String())
	}
}

func TestRunVersionCommandPrintsBuildDetails(t *testing.T) {
	t.Cleanup(func() {
		buildinfo.Version = "dev"
		buildinfo.Commit = "unknown"
		buildinfo.BuildTime = "unknown"
	})

	buildinfo.Version = "2.0.0"
	buildinfo.Commit = "abc1234"
	buildinfo.BuildTime = "2026-03-12T00:00:00Z"

	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode := Run([]string{"version"}, &stdout, &stderr)

	if exitCode != 0 {
		t.Fatalf("expected exit code 0, got %d", exitCode)
	}

	if !strings.Contains(stdout.String(), "version     2.0.0") {
		t.Fatalf("expected version details, got %q", stdout.String())
	}

	if !strings.Contains(stdout.String(), "commit      abc1234") {
		t.Fatalf("expected commit details, got %q", stdout.String())
	}

	if !strings.Contains(stdout.String(), "built       2026-03-12T00:00:00Z") {
		t.Fatalf("expected build time details, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "Reconcile-aware traffic shaping for Xray runtimes on Linux.") {
		t.Fatalf("expected tagline in version details, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "Build:") {
		t.Fatalf("expected build section in version details, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "Project:") {
		t.Fatalf("expected project section in version details, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "creator     YrustPd") {
		t.Fatalf("expected creator details, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "repository  https://github.com/PdYrust/RayLimit") {
		t.Fatalf("expected repository details, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "telegram    https://t.me/PdYrust") {
		t.Fatalf("expected telegram details, got %q", stdout.String())
	}
	if strings.Contains(stdout.String(), "https://github.com/YrustPd") {
		t.Fatalf("expected personal github url to be absent from version details, got %q", stdout.String())
	}

	if stderr.Len() != 0 {
		t.Fatalf("expected no stderr output, got %q", stderr.String())
	}
}

func TestRunRejectsUnknownCommand(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode := Run([]string{"unknown"}, &stdout, &stderr)

	if exitCode != 2 {
		t.Fatalf("expected exit code 2, got %d", exitCode)
	}

	if stdout.Len() != 0 {
		t.Fatalf("expected no stdout output, got %q", stdout.String())
	}

	if !strings.Contains(stderr.String(), `error validation: unknown command "unknown"`) {
		t.Fatalf("expected unknown command error, got %q", stderr.String())
	}

	if !strings.Contains(stderr.String(), `raylimit help`) {
		t.Fatalf("expected usage hint, got %q", stderr.String())
	}
}

func TestRunHelpForLimitCommand(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode := Run([]string{"help", "limit"}, &stdout, &stderr)

	if exitCode != 0 {
		t.Fatalf("expected exit code 0, got %d", exitCode)
	}

	if !strings.Contains(stdout.String(), "Usage:\n  raylimit limit") {
		t.Fatalf("expected limit command help, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "IP-targeted limiting currently supports a runtime-local shared baseline with --ip all, specific IP override limits, and specific IP unlimited exceptions.") {
		t.Fatalf("expected limit command description in help output, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "Plan first by default. Add --execute only when the selected limiter path is concrete and the local environment can apply tc state safely.") {
		t.Fatalf("expected planning-first limit help text, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "--allow-missing-tc-state") {
		t.Fatalf("expected reconcile-aware limit help text, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "Planning and execution:") {
		t.Fatalf("expected planning-and-execution help section, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "--remove") {
		t.Fatalf("expected remove workflow help text, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "--ip <ip|all>") || !strings.Contains(stdout.String(), "--inbound <tag>") || !strings.Contains(stdout.String(), "--outbound <tag>") {
		t.Fatalf("expected ip, inbound, and outbound workflow help text, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "--ip <ip|all>                     Specific client IP or all client IPs within the selected runtime") {
		t.Fatalf("expected shared-baseline target help text, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "--ip-aggregation shared|per_ip    Aggregation mode for --ip all (default: shared)") {
		t.Fatalf("expected ip aggregation help text, got %q", stdout.String())
	}
	if strings.Contains(stdout.String(), "--inbound <tag>                   Inbound-scoped runtime workflow target (concrete for one readable concrete TCP listener)") {
		t.Fatalf("expected inbound help wording to be refreshed, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "--inbound <tag>                   Inbound-scoped target (concrete for one readable concrete TCP listener)") {
		t.Fatalf("expected inbound concrete-selector help text, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "--outbound <tag>                  Outbound-scoped target (concrete when readable Xray config proves one unique non-zero socket mark without proxy or dialer-proxy indirection)") {
		t.Fatalf("expected outbound concrete-socket-mark help text, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "Examples:") {
		t.Fatalf("expected examples section in limit help, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "raylimit limit --pid 4242 --ip all --device eth0 --direction upload --rate 1048576") {
		t.Fatalf("expected ip all baseline example in limit help, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "raylimit limit --pid 4242 --ip all --ip-aggregation per_ip --device eth0 --direction upload --rate 1048576") {
		t.Fatalf("expected per_ip example in limit help, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "raylimit limit --pid 4242 --ip all --ip-aggregation per_ip --device eth0 --direction upload --remove") {
		t.Fatalf("expected per_ip remove example in limit help, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "--unlimited") {
		t.Fatalf("expected unlimited exception help text, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "--unlimited                       Specific IP unlimited exception that bypasses any matching shared --ip all baseline") {
		t.Fatalf("expected shared-baseline unlimited help text, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "raylimit limit --pid 4242 --ip 203.0.113.4 --device eth0 --direction upload --unlimited") {
		t.Fatalf("expected specific ip unlimited example in limit help, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "raylimit limit --pid 4242 --inbound api-in --device eth0 --direction upload --rate 1048576") {
		t.Fatalf("expected inbound example in limit help, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "Rule precedence:") {
		t.Fatalf("expected coexistence guidance in limit help, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "specific IP target overrides a shared --ip all baseline") {
		t.Fatalf("expected ip all precedence guidance, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "Current execution paths:") {
		t.Fatalf("expected limiter-status guidance, got %q", stdout.String())
	}
	// The help must not promise a matchall baseline: that is the filter which
	// shaped the whole device, and --execute is refused without a mark now.
	if strings.Contains(stdout.String(), "matchall attachment") {
		t.Fatalf("the help still describes a matchall baseline, which --ip all no longer installs: %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "--ip all installs a runtime-local shared baseline keyed on the runtime's socket mark") {
		t.Fatalf("expected the help to say the shared baseline is keyed on the socket mark, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "Without a usable mark --execute is refused") {
		t.Fatalf("expected the help to say what happens without a mark, got %q", stdout.String())
	}
	// The per-inbound per-user form and the daemon's rule storage are public
	// behaviour and belong in the help.
	if !strings.Contains(stdout.String(), "With --per-ip, every user of that inbound gets a separate limit") {
		t.Fatalf("expected --per-ip guidance in help text, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "Keeping a limit in place:") || !strings.Contains(stdout.String(), "--once --execute runs it one time without storing a rule") {
		t.Fatalf("expected the help to explain that --execute stores a rule and --once does not, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "--ip all --ip-aggregation per_ip expands the current live client IP set through Xray-backed session evidence and reuses the specific IP direct attachment path for apply and remove. Shared root-qdisc cleanup stays conservative and only runs when the current visible client IP set proves that cleanup is safe. When live evidence is unavailable or insufficient, planning is blocked and execution is refused.") {
		t.Fatalf("expected per_ip workflow guidance in help text, got %q", stdout.String())
	}
	if !strings.Contains(stdout.String(), "--inbound adds concrete nftables mark plus tc fw attachment when readable Xray config proves one concrete TCP listener for the selected inbound tag.") {
		t.Fatalf("expected inbound workflow boundary guidance in help text, got %q", stdout.String())
	}

	if !strings.Contains(stdout.String(), "--outbound adds concrete nftables output matching plus tc fw attachment when readable Xray config proves one unique non-zero outbound socket mark without proxy or dialer-proxy indirection.") {
		t.Fatalf("expected outbound workflow boundary guidance in help text, got %q", stdout.String())
	}
	if strings.Contains(stdout.String(), "--connection <session-id>") {
		t.Fatalf("expected connection workflow help text to be removed, got %q", stdout.String())
	}

	if stderr.Len() != 0 {
		t.Fatalf("expected no stderr output, got %q", stderr.String())
	}
}

func TestRunLimitRejectsUnlimitedWithIPAllTarget(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode := Run([]string{"limit", "--pid", "4242", "--ip", "all", "--device", "eth0", "--direction", "upload", "--unlimited"}, &stdout, &stderr)

	if exitCode != 2 {
		t.Fatalf("expected exit code 2, got %d", exitCode)
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected no stdout output, got %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "--unlimited is only valid with a specific --ip target") {
		t.Fatalf("expected unlimited validation error, got %q", stderr.String())
	}
}

func TestRunLimitRejectsUnlimitedWithInboundTarget(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode := Run([]string{"limit", "--pid", "4242", "--inbound", "api-in", "--device", "eth0", "--direction", "upload", "--unlimited"}, &stdout, &stderr)

	if exitCode != 2 {
		t.Fatalf("expected exit code 2, got %d", exitCode)
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected no stdout output, got %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "--unlimited is only valid with a specific --ip target") {
		t.Fatalf("expected inbound-plus-unlimited validation error, got %q", stderr.String())
	}
}

func TestRunLimitRejectsIPAggregationWithoutIPAllTarget(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode := Run([]string{"limit", "--pid", "4242", "--ip", "203.0.113.10", "--ip-aggregation", "per_ip", "--device", "eth0", "--direction", "upload", "--rate", "2048"}, &stdout, &stderr)

	if exitCode != 2 {
		t.Fatalf("expected exit code 2, got %d", exitCode)
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected no stdout output, got %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "--ip-aggregation is only valid with --ip all") {
		t.Fatalf("expected ip aggregation validation error, got %q", stderr.String())
	}
}

func TestRunLimitAllowsPerIPAggregationWithRemoveValidation(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	// This test is about argument validation. A stub discovery service keeps
	// it off the host's process table and container runtime, which the
	// package-level Run would consult.
	app := NewApp(&stubDiscoveryService{})
	exitCode := app.Run([]string{"limit", "--pid", "4242", "--ip", "all", "--ip-aggregation", "per_ip", "--device", "eth0", "--direction", "upload", "--remove"}, &stdout, &stderr)

	if exitCode == 2 {
		t.Fatalf("expected per_ip remove to pass validation, got exit code %d with stderr %q", exitCode, stderr.String())
	}
	if strings.Contains(stderr.String(), "--ip-aggregation per_ip currently supports apply only") {
		t.Fatalf("expected per_ip remove validation to stay enabled, got %q", stderr.String())
	}
}

func TestRunLimitRejectsRateWithUnlimited(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode := Run([]string{"limit", "--pid", "4242", "--ip", "203.0.113.10", "--device", "eth0", "--direction", "upload", "--rate", "2048", "--unlimited"}, &stdout, &stderr)

	if exitCode != 2 {
		t.Fatalf("expected exit code 2, got %d", exitCode)
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected no stdout output, got %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "cannot use --rate with --unlimited") {
		t.Fatalf("expected rate-plus-unlimited validation error, got %q", stderr.String())
	}
}

func TestRunLimitRejectsRemoveWithUnlimited(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode := Run([]string{"limit", "--pid", "4242", "--ip", "203.0.113.10", "--device", "eth0", "--direction", "upload", "--remove", "--unlimited"}, &stdout, &stderr)

	if exitCode != 2 {
		t.Fatalf("expected exit code 2, got %d", exitCode)
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected no stdout output, got %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "cannot use --unlimited with --remove") {
		t.Fatalf("expected remove-plus-unlimited validation error, got %q", stderr.String())
	}
}

func TestRunLimitRejectsAllowMissingTCStateWithoutExecute(t *testing.T) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer

	exitCode := Run([]string{"limit", "--pid", "4242", "--ip", "203.0.113.10", "--device", "eth0", "--direction", "upload", "--rate", "2048", "--allow-missing-tc-state"}, &stdout, &stderr)

	if exitCode != 2 {
		t.Fatalf("expected exit code 2, got %d", exitCode)
	}
	if stdout.Len() != 0 {
		t.Fatalf("expected no stdout output, got %q", stdout.String())
	}
	if !strings.Contains(stderr.String(), "--allow-missing-tc-state requires --execute") {
		t.Fatalf("expected allow-missing-tc-state validation error, got %q", stderr.String())
	}
}

// TestForkHelperProcess is not a test. It is re-executed as a long-lived
// process under a non-xray name by TestRunDiscoverHonorsXrayBinaryOverride.
func TestForkHelperProcess(t *testing.T) {
	if os.Getenv("RAYLIMIT_FORK_HELPER") != "1" {
		return
	}
	time.Sleep(30 * time.Second)
	os.Exit(0)
}

// --xray-binary must change what `discover` finds. It was accepted and
// ignored: a fork whose binary has a non-xray name was never discovered, even
// though the docs show `raylimit discover --xray-binary /path/to/fork` and the
// Docker provider's own hint tells the operator to override detection with it.
// This runs a real, live process with a non-xray name and discovers it by path.
func TestRunDiscoverHonorsXrayBinaryOverride(t *testing.T) {
	dir := t.TempDir()
	fork := filepath.Join(dir, "stealth-fork-amd64")
	body, err := os.ReadFile(os.Args[0])
	if err != nil {
		t.Skipf("cannot read the test binary to make a fork copy: %v", err)
	}
	if err := os.WriteFile(fork, body, 0o755); err != nil {
		t.Fatalf("write fork copy: %v", err)
	}
	child := exec.Command(fork, "-test.run=^TestForkHelperProcess$")
	child.Env = append(os.Environ(), "RAYLIMIT_FORK_HELPER=1")
	if err := child.Start(); err != nil {
		t.Skipf("cannot start the fork copy: %v", err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	want := strconv.Itoa(child.Process.Pid)

	// discovery must be able to read this process's executable; on a host
	// that hides /proc/<pid>/exe the test cannot exercise the override.
	if exe, err := os.Readlink(filepath.Join("/proc", want, "exe")); err != nil || filepath.Clean(exe) != filepath.Clean(fork) {
		t.Skipf("/proc/%s/exe is not readable as the fork (%q, %v); the override cannot be exercised here", want, exe, err)
	}

	discover := func(override string) (found bool, reasons string) {
		var stdout, stderr bytes.Buffer
		// Only the host provider: this test is about /proc discovery, and a
		// container runtime is neither needed nor available everywhere.
		app := newAppWithOverrides(cliOverrides{xrayBinary: override})
		app.discovery = discovery.NewService(discovery.NewHostProviderWithBinaryOverride(override))
		if code := app.Run([]string{"discover", "--format", "json"}, &stdout, &stderr); code != 0 {
			t.Fatalf("discover --xray-binary %q exited %d: %s", override, code, stderr.String())
		}
		var result struct {
			Targets []struct {
				HostProcess struct {
					PID int `json:"pid"`
				} `json:"host_process"`
				Evidence *struct {
					Reasons []string `json:"reasons"`
				} `json:"evidence"`
			} `json:"targets"`
		}
		if err := json.Unmarshal(stdout.Bytes(), &result); err != nil {
			t.Fatalf("decode: %v", err)
		}
		for _, target := range result.Targets {
			if strconv.Itoa(target.HostProcess.PID) == want {
				if target.Evidence != nil {
					reasons = strings.Join(target.Evidence.Reasons, "; ")
				}
				return true, reasons
			}
		}
		return false, ""
	}

	// Without the override the fork is invisible: its name is not xray family.
	if found, _ := discover(""); found {
		t.Fatalf("a non-xray-named binary must not be discovered without --xray-binary")
	}
	// By full path it is found, and the reason names the override.
	found, reasons := discover(fork)
	if !found {
		t.Fatalf("discover --xray-binary %s did not report the fork (pid %s)", fork, want)
	}
	if !strings.Contains(reasons, "--xray-binary") {
		t.Fatalf("the detection reason must name the override, got %q", reasons)
	}
	// By bare name too, as the help text promises "path/name".
	if found, _ := discover("stealth-fork-amd64"); !found {
		t.Fatalf("discover --xray-binary stealth-fork-amd64 did not report the fork (pid %s)", want)
	}
}
