package cli

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"

	"github.com/PdYrust/RayLimit/internal/xraytest"
)

// `--ip all` must shape ONLY xray's traffic, never the whole device. The
// docs promise "runtime-local"; the matchall filter did not deliver that.
// Here xray runs as root and marks its sockets. A download THROUGH xray must
// be limited; a download that BYPASSES xray on the same device must not move.
func TestLiveExecuteIPAllShapesOnlyXray(t *testing.T) {
	shapingSandbox(t)
	accounts := []xraytest.Account{{User: "alice", Pass: "pw-a"}}
	runtime := xraytest.Start(t, xraytest.Options{StatsUserOnline: true, Accounts: accounts, SocketMark: 255})
	alice := accounts[0]
	t.Cleanup(restoreLoopback)

	viaBefore := measuredThroughput(t, runtime, alice, "127.0.0.2", xraytest.Download)
	bypassBefore := directThroughput(t, runtime.Origin.Addr, "127.0.0.3")

	runLimitExecuted(t, runtime,
		"--pid", itoa(runtime.PID),
		"--ip", "all", "--device", "lo", "--direction", "download", "--rate", "1048576",
	)

	viaAfter := measuredThroughput(t, runtime, alice, "127.0.0.2", xraytest.Download)
	bypassAfter := directThroughput(t, runtime.Origin.Addr, "127.0.0.3")

	t.Logf("through xray : %.0f -> %.0f KiB/s", viaBefore/1024, viaAfter/1024)
	t.Logf("bypass xray : %.0f -> %.0f KiB/s", bypassBefore/1024, bypassAfter/1024)
	if viaAfter > 2*1024*1024 {
		t.Fatalf("--ip all did not limit xray's own client: %.0f KiB/s with a 1024 KiB/s limit\n%s", viaAfter/1024, tcState())
	}
	if bypassAfter < bypassBefore/4 {
		t.Fatalf("--ip all shaped traffic that does not belong to xray: bypass went from %.0f to %.0f KiB/s\n%s", bypassBefore/1024, bypassAfter/1024, tcState())
	}
}

// Without a mark there is no way to tell xray's packets from anyone else's on
// the device. The old build installed a matchall filter here and throttled the
// whole host. `--ip all` must refuse instead of guessing, and say why.
func TestLiveExecuteIPAllRefusesWhenXrayHasNoMark(t *testing.T) {
	shapingSandbox(t)
	accounts := []xraytest.Account{{User: "alice", Pass: "pw-a"}}
	runtime := xraytest.Start(t, xraytest.Options{StatsUserOnline: true, Accounts: accounts})
	t.Cleanup(restoreLoopback)

	app := NewApp(nil)
	app.overrides.xrayBinary = runtime.Binary
	app.privilegeStatus = rootPrivilege
	var stdout, stderr bytes.Buffer
	code := app.Run([]string{"limit", "--format", "json", "--execute",
		"--pid", itoa(runtime.PID), "--ip", "all", "--device", "lo", "--direction", "download", "--rate", "1048576"}, &stdout, &stderr)

	if code == 0 {
		t.Fatalf("--ip all executed although xray has no socket mark; the whole device would be throttled\n%s", tcState())
	}
	if out, _ := exec.Command("tc", "qdisc", "show", "dev", "lo").CombinedOutput(); strings.Contains(string(out), "htb") {
		t.Fatalf("a refused --ip all still installed a qdisc on lo:\n%s", out)
	}
	if !strings.Contains(stderr.String()+stdout.String(), "sockopt") || !strings.Contains(stderr.String()+stdout.String(), "mark") {
		t.Fatalf("the refusal must tell the operator what to add to the xray config:\nstderr:\n%s", stderr.String())
	}
}
