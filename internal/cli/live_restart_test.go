package cli

import (
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/PdYrust/RayLimit/internal/discovery"
	"github.com/PdYrust/RayLimit/internal/limiter"
	"github.com/PdYrust/RayLimit/internal/policy"
	"github.com/PdYrust/RayLimit/internal/tc"
	"github.com/PdYrust/RayLimit/internal/xraytest"
)

// A restart gives a host Xray a new PID. RayLimit folds the PID into the class
// id and the owner key of everything it shapes, so a limit applied before the
// restart is invisible to `--remove` issued after it: the command sees no
// applied state, plans nothing, and the stale filter keeps throttling the
// client. Nothing in the kernel knows which PID created it, so the limit can
// only be found again through something that survives a restart.
func TestLiveExecuteRemoveFindsLimitAfterXrayRestart(t *testing.T) {
	shapingSandbox(t)
	accounts := []xraytest.Account{{User: "alice", Pass: "pw-a"}}
	runtime := xraytest.Start(t, xraytest.Options{StatsUserOnline: true, Accounts: accounts})
	alice := accounts[0]
	t.Cleanup(restoreLoopback)

	runLimitExecuted(t, runtime,
		"--pid", itoa(runtime.PID),
		"--ip", "127.0.0.2", "--device", "lo", "--direction", "download", "--rate", "1048576",
	)
	shaped := measuredThroughput(t, runtime, alice, "127.0.0.2", xraytest.Download)
	if shaped > 2*1024*1024 {
		t.Fatalf("precondition: the limit was not applied (%.0f KiB/s)\n%s", shaped/1024, tcState())
	}

	restarted := runtime.Restart(t)
	removeLimit(t, restarted, "download")
	t.Logf("tc state after --remove with the new pid:\n%s", tcState())
	if t.Failed() {
		return
	}

	restored := measuredThroughput(t, restarted, alice, "127.0.0.2", xraytest.Download)

	t.Logf("alice download: shaped %.0f KiB/s, after restart + remove %.0f KiB/s", shaped/1024, restored/1024)
	if restored < 8*shaped {
		t.Fatalf("the limit survived the restart and --remove did not find it: shaped %.0f KiB/s, still %.0f KiB/s", shaped/1024, restored/1024)
	}
}

// The control: without a restart the same remove succeeds today. If this
// passes while the restart test fails, the PID is the only thing that matters.
func TestLiveExecuteRemoveWorksWithoutRestart(t *testing.T) {
	shapingSandbox(t)
	accounts := []xraytest.Account{{User: "alice", Pass: "pw-a"}}
	runtime := xraytest.Start(t, xraytest.Options{StatsUserOnline: true, Accounts: accounts})
	alice := accounts[0]
	t.Cleanup(restoreLoopback)

	runLimitExecuted(t, runtime,
		"--pid", itoa(runtime.PID),
		"--ip", "127.0.0.2", "--device", "lo", "--direction", "download", "--rate", "1048576",
	)
	shaped := measuredThroughput(t, runtime, alice, "127.0.0.2", xraytest.Download)
	removeLimit(t, runtime, "download")
	restored := measuredThroughput(t, runtime, alice, "127.0.0.2", xraytest.Download)

	t.Logf("alice download: shaped %.0f KiB/s, after remove %.0f KiB/s", shaped/1024, restored/1024)
	if restored < 8*shaped {
		t.Fatalf("remove did not restore speed: shaped %.0f KiB/s, still %.0f KiB/s", shaped/1024, restored/1024)
	}
}

// An operator who upgrades RayLimit has limits on the device that were keyed
// on the PID by the older build. This build must still find and remove them.
// The stale state is installed exactly as the older build would have (class
// id and filter preference derived from the legacy key), by hand with tc.
func TestLiveExecuteRemoveFindsLegacyPIDKeyedLimit(t *testing.T) {
	shapingSandbox(t)
	accounts := []xraytest.Account{{User: "alice", Pass: "pw-a"}}
	runtime := xraytest.Start(t, xraytest.Options{StatsUserOnline: true, Accounts: accounts})
	alice := accounts[0]
	t.Cleanup(restoreLoopback)

	// Install the legacy-shaped state with tc directly, the way an old build left it.
	legacy := legacyStateFor(t, runtime, "127.0.0.2", "download")
	mustTC(t, "qdisc", "add", "dev", "lo", "root", "handle", "1:", "htb", "default", "0")
	mustTC(t, "class", "replace", "dev", "lo", "parent", "1:", "classid", legacy.classID, "htb", "rate", "1048576bps", "ceil", "1048576bps")
	mustTC(t, "filter", "replace", "dev", "lo", "parent", "1:", "protocol", "ip", "pref", legacy.pref, "u32", "match", "ip", "dst", "127.0.0.2/32", "flowid", legacy.classID)

	shaped := measuredThroughput(t, runtime, alice, "127.0.0.2", xraytest.Download)
	if shaped > 2*1024*1024 {
		t.Fatalf("precondition: the legacy limit was not installed (%.0f KiB/s)\n%s", shaped/1024, tcState())
	}

	removeLimit(t, runtime, "download")

	restored := measuredThroughput(t, runtime, alice, "127.0.0.2", xraytest.Download)
	t.Logf("alice download: legacy-shaped %.0f KiB/s, after remove %.0f KiB/s", shaped/1024, restored/1024)
	if restored < 8*shaped {
		t.Fatalf("a limit keyed by an older build survived --remove: still %.0f KiB/s\n%s", restored/1024, tcState())
	}
}

// legacyState is the class id and filter preference the previous build would
// have derived for this runtime, IP and direction.
type legacyState struct {
	classID string
	pref    string
}

func legacyStateFor(t *testing.T, runtime *xraytest.Runtime, ip string, direction string) legacyState {
	t.Helper()

	session := discovery.Session{
		Runtime: discovery.SessionRuntime{Source: discovery.DiscoverySourceHostProcess, Name: "xray", HostPID: runtime.PID},
		Client:  discovery.SessionClient{IP: ip},
	}
	subject, err := limiter.SubjectFromTarget(policy.Target{Kind: policy.TargetKindIP, Value: ip}, session)
	if err != nil {
		t.Fatalf("subject: %v", err)
	}
	dir := tc.DirectionDownload
	if direction == "upload" {
		dir = tc.DirectionUpload
	}
	// Ask the planner for legacy keys: this is byte-for-byte the state an
	// older build produced for this runtime, IP and direction.
	plan, err := (tc.Planner{LegacyKeys: true}).Plan(limiter.Action{Kind: limiter.ActionInspect, Subject: subject}, tc.Scope{Device: "lo", Direction: dir})
	if err != nil {
		t.Fatalf("legacy plan: %v", err)
	}
	if len(plan.AttachmentExecution.Rules) != 1 {
		t.Fatalf("expected one legacy attachment rule, got %#v", plan.AttachmentExecution.Rules)
	}
	return legacyState{classID: plan.Handles.ClassID, pref: strconv.Itoa(int(plan.AttachmentExecution.Rules[0].Preference))}
}

func mustTC(t *testing.T, args ...string) {
	t.Helper()

	if out, err := exec.Command("tc", args...).CombinedOutput(); err != nil {
		t.Fatalf("tc %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}
