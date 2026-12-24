package cli

import (
	"bytes"
	"context"
	"reflect"
	"testing"

	"github.com/PdYrust/RayLimit/internal/discovery"
	"github.com/PdYrust/RayLimit/internal/privilege"
	"github.com/PdYrust/RayLimit/internal/tc"
)

func TestSplitGlobalOverrides(t *testing.T) {
	overrides, remaining, err := splitGlobalOverrides([]string{
		"--xray-binary", "/opt/xray/xray-linux-amd64",
		"--container-cli=podman",
		"--tc-binary", "/sbin/tc",
		"discover", "--format", "json",
	})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if overrides.xrayBinary != "/opt/xray/xray-linux-amd64" {
		t.Fatalf("unexpected xray binary override: %q", overrides.xrayBinary)
	}
	if overrides.containerCLI != "podman" {
		t.Fatalf("unexpected container CLI override: %q", overrides.containerCLI)
	}
	if overrides.tcBinary != "/sbin/tc" {
		t.Fatalf("unexpected tc binary override: %q", overrides.tcBinary)
	}
	if !reflect.DeepEqual(remaining, []string{"discover", "--format", "json"}) {
		t.Fatalf("unexpected remaining args: %#v", remaining)
	}
}

func TestSplitGlobalOverridesStopsAtSubcommand(t *testing.T) {
	overrides, remaining, err := splitGlobalOverrides([]string{"discover", "--container-cli", "podman"})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if overrides != (cliOverrides{}) {
		t.Fatalf("expected no overrides before the subcommand, got %#v", overrides)
	}
	if !reflect.DeepEqual(remaining, []string{"discover", "--container-cli", "podman"}) {
		t.Fatalf("unexpected remaining args: %#v", remaining)
	}
}

func TestSplitGlobalOverridesRequiresValue(t *testing.T) {
	if _, _, err := splitGlobalOverrides([]string{"--xray-binary"}); err == nil {
		t.Fatal("expected an error when a global override flag is missing its value")
	}
}

func TestResolveOverridesEnvFallback(t *testing.T) {
	t.Setenv("RAYLIMIT_XRAY_BINARY", "/opt/xray/xray")
	t.Setenv("RAYLIMIT_CONTAINER_CLI", "nerdctl")
	t.Setenv("RAYLIMIT_TC_BINARY", "/usr/sbin/tc")

	resolved := resolveOverrides(cliOverrides{})
	if resolved.xrayBinary != "/opt/xray/xray" {
		t.Fatalf("expected env xray binary, got %q", resolved.xrayBinary)
	}
	if resolved.containerCLI != "nerdctl" {
		t.Fatalf("expected env container CLI, got %q", resolved.containerCLI)
	}
	if resolved.tcBinary != "/usr/sbin/tc" {
		t.Fatalf("expected env tc binary, got %q", resolved.tcBinary)
	}
}

func TestResolveOverridesFlagWinsOverEnv(t *testing.T) {
	t.Setenv("RAYLIMIT_XRAY_BINARY", "/env/xray")

	resolved := resolveOverrides(cliOverrides{xrayBinary: "/flag/xray"})
	if resolved.xrayBinary != "/flag/xray" {
		t.Fatalf("expected the flag value to win, got %q", resolved.xrayBinary)
	}
}

func TestNewAppWithOverridesWiresSessionProvider(t *testing.T) {
	app := newAppWithOverrides(cliOverrides{
		xrayBinary:   "/opt/xray/xray-linux-amd64",
		containerCLI: "podman",
	})

	provider, ok := app.sessionEvidenceProvider().(discovery.XraySessionEvidenceProvider)
	if !ok {
		t.Fatalf("expected a default XraySessionEvidenceProvider, got %T", app.sessionEvidenceProvider())
	}
	if provider.XrayBinaryOverride != "/opt/xray/xray-linux-amd64" {
		t.Fatalf("expected xray binary override to be wired, got %q", provider.XrayBinaryOverride)
	}
	if provider.ContainerCLI != "podman" {
		t.Fatalf("expected container CLI override to be wired, got %q", provider.ContainerCLI)
	}
}

func TestNewAppWithOverridesWiresPlannerTCBinary(t *testing.T) {
	app := newAppWithOverrides(cliOverrides{tcBinary: "/sbin/tc"})

	planner, ok := app.planner().(tc.Planner)
	if !ok {
		t.Fatalf("expected a default tc.Planner, got %T", app.planner())
	}
	if planner.Binary != "/sbin/tc" {
		t.Fatalf("expected tc binary override to be wired, got %q", planner.Binary)
	}
}

func TestSplitGlobalOverridesParsesNftBinary(t *testing.T) {
	overrides, remaining, err := splitGlobalOverrides([]string{
		"--nft-binary", "/usr/local/sbin/nft",
		"limit", "--pid", "4242",
	})
	if err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	if overrides.nftBinary != "/usr/local/sbin/nft" {
		t.Fatalf("unexpected nft binary override: %q", overrides.nftBinary)
	}
	if !reflect.DeepEqual(remaining, []string{"limit", "--pid", "4242"}) {
		t.Fatalf("unexpected remaining args: %#v", remaining)
	}
}

// Case 1: a --nft-binary flag value reaches the mark-attachment nft binary path
// via the constructed NftablesInspector.
func TestNewAppWithOverridesWiresNftablesInspectorBinary(t *testing.T) {
	app := newAppWithOverrides(cliOverrides{nftBinary: "/usr/local/sbin/nft"})

	inspector, ok := app.nftablesInspector().(tc.NftablesInspector)
	if !ok {
		t.Fatalf("expected a default tc.NftablesInspector, got %T", app.nftablesInspector())
	}
	if inspector.Binary != "/usr/local/sbin/nft" {
		t.Fatalf("expected nft binary override to be wired, got %q", inspector.Binary)
	}
}

// Case 2: RAYLIMIT_NFT_BINARY is honored when no flag is supplied.
func TestResolveOverridesNftBinaryEnvFallback(t *testing.T) {
	t.Setenv("RAYLIMIT_NFT_BINARY", "/usr/local/sbin/nft")

	resolved := resolveOverrides(cliOverrides{})
	if resolved.nftBinary != "/usr/local/sbin/nft" {
		t.Fatalf("expected env nft binary, got %q", resolved.nftBinary)
	}
}

// Case 3: the flag wins when both the flag and the env var are set.
func TestResolveOverridesNftBinaryFlagWinsOverEnv(t *testing.T) {
	t.Setenv("RAYLIMIT_NFT_BINARY", "/env/nft")

	resolved := resolveOverrides(cliOverrides{nftBinary: "/flag/nft"})
	if resolved.nftBinary != "/flag/nft" {
		t.Fatalf("expected the flag value to win, got %q", resolved.nftBinary)
	}
}

// Case 4: with neither flag nor env set, the inspector carries no override so
// the tc layer falls back to the default nft binary (backwards-compatible).
func TestNewAppWithoutNftOverrideUsesDefaultBinary(t *testing.T) {
	app := newAppWithOverrides(cliOverrides{})

	inspector, ok := app.nftablesInspector().(tc.NftablesInspector)
	if !ok {
		t.Fatalf("expected a default tc.NftablesInspector, got %T", app.nftablesInspector())
	}
	if inspector.Binary != "" {
		t.Fatalf("expected no nft binary override, got %q", inspector.Binary)
	}
}

// --tc-binary and --nft-binary must reach every command RayLimit runs: the
// tc plan, the tc read steps, and every nft step. An operator who points
// RayLimit at a non-standard binary was shown the right path in the dry-run
// while the real execution and the state reads called the plain names.
func TestRunLimitRoutesOverrideBinariesIntoEveryCommand(t *testing.T) {
	target := testLimitRuntimeTarget()
	target.APICapability = &discovery.APICapability{
		Status:     discovery.APICapabilityStatusLikelyConfigured,
		Reason:     "test",
		SocketMark: 255,
	}
	service := &stubDiscoveryService{result: discovery.Result{Targets: []discovery.RuntimeTarget{target}}}
	app := NewApp(service)
	runner := &stubTCRunner{}
	app.tcRunner = runner
	app.privilegeStatus = func() privilege.Status { return privilege.Status{EUID: 0, IsRoot: true} }
	// Global overrides are parsed by the package-level Run; App.Run sees them
	// already resolved on the App.
	app.overrides.tcBinary = "/opt/tc"
	app.overrides.nftBinary = "/opt/nft"

	var stdout, stderr bytes.Buffer
	// --ip all takes the fw path: a tc qdisc, a tc class, and a tc fw filter.
	exitCode := app.Run([]string{"limit", "--format", "json", "--pid", "4242", "--ip", "all", "--device", "lo", "--direction", "upload", "--rate", "2048", "--execute"}, &stdout, &stderr)
	if exitCode != 0 {
		t.Fatalf("exit code = %d\nstderr:\n%s", exitCode, stderr.String())
	}
	if len(runner.commands) == 0 {
		t.Fatal("expected tc commands")
	}
	for _, command := range runner.commands {
		if command.Path != "/opt/tc" {
			t.Fatalf("a tc command ignored --tc-binary: %q %v", command.Path, command.Args)
		}
	}

	// --inbound takes the mark path, which is where the nft steps live. The
	// selector is stubbed to one concrete listener, as a readable config would.
	app.inboundSelector = concreteInboundSelector{}
	stdout.Reset()
	stderr.Reset()
	runner.commands = nil
	exitCode = app.Run([]string{"limit", "--format", "json", "--pid", "4242", "--inbound", "api-in", "--device", "lo", "--direction", "upload", "--rate", "2048", "--execute"}, &stdout, &stderr)
	if exitCode != 0 {
		t.Fatalf("exit code = %d\nstderr:\n%s", exitCode, stderr.String())
	}
	sawNft := false
	for _, command := range runner.commands {
		switch command.Path {
		case "/opt/tc":
		case "/opt/nft":
			sawNft = true
		default:
			t.Fatalf("a command ignored the binary overrides: %q %v", command.Path, command.Args)
		}
	}
	if !sawNft {
		t.Fatalf("expected nft steps through --nft-binary, commands: %+v", runner.commands)
	}
}

// Reading state must go through --tc-binary too: the plan is built against
// one binary and the state is read with another when the inspector ignores it.
func TestRunInspectRoutesTCBinaryIntoStateReads(t *testing.T) {
	service := &stubDiscoveryService{result: discovery.Result{Targets: []discovery.RuntimeTarget{testLimitRuntimeTarget()}}}
	app := NewApp(service)
	runner := &stubTCRunner{}
	app.tcRunner = runner
	app.privilegeStatus = func() privilege.Status { return privilege.Status{EUID: 0, IsRoot: true} }
	app.overrides.tcBinary = "/opt/tc"
	// No inspector stub: the real Inspector runs, through the recording runner,
	// so the read commands are visible.

	var stdout, stderr bytes.Buffer
	_ = app.Run([]string{"limit", "--format", "json", "--pid", "4242", "--ip", "203.0.113.10", "--device", "lo", "--direction", "upload", "--rate", "2048"}, &stdout, &stderr)
	if len(runner.commands) == 0 {
		t.Fatalf("expected the dry-run to read tc state\nstderr:\n%s", stderr.String())
	}
	for _, command := range runner.commands {
		if command.Path != "/opt/tc" {
			t.Fatalf("a state read ignored --tc-binary: %q %v", command.Path, command.Args)
		}
	}
}

// concreteInboundSelector stands in for a readable config that proves one
// concrete TCP listener for the asked tag.
type concreteInboundSelector struct{}

func (concreteInboundSelector) Derive(_ context.Context, _ discovery.RuntimeTarget, inboundTag string) (discovery.InboundMarkSelectorResult, error) {
	return discovery.InboundMarkSelectorResult{
		Selector: &discovery.InboundMarkSelector{
			Tag:           inboundTag,
			Network:       "tcp",
			ListenAddress: "127.0.0.1",
			Port:          8443,
			Expression:    []string{"ip", "daddr", "127.0.0.1", "tcp", "dport", "8443"},
			Description:   "tcp listener 127.0.0.1:8443 for inbound tag \"" + inboundTag + "\"",
		},
	}, nil
}
