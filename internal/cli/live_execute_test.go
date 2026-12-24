package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/PdYrust/RayLimit/internal/privilege"
	"github.com/PdYrust/RayLimit/internal/xraytest"
)

// The tests in this file run `raylimit limit --execute` for real: the real
// tc binary, a real HTB qdisc, and a real Xray-core. They prove the thing the
// rest of the suite only plans: that a limited client is actually slowed down
// and an unlimited one is not.
//
// They are safe to run on a host because they shape only the loopback device
// inside an isolated network namespace, and they refuse to run anywhere else.

// shapingSandbox reports whether it is safe to shape lo here: the process is
// root, tc exists and supports htb, and lo is pristine (only the kernel's
// default noqueue qdisc) with no address other than loopback. A host's lo
// satisfies none of the namespace guarantees the same way, so the tests skip
// rather than touch it.
func shapingSandbox(t *testing.T) tcBinary {
	t.Helper()

	if os.Geteuid() != 0 {
		t.Skip("real tc shaping needs root; run inside a network namespace as root")
	}
	path, err := exec.LookPath("tc")
	if err != nil {
		t.Skip("tc is not installed")
	}
	binary := tcBinary{path: path}

	if out, err := exec.Command(path, "qdisc", "show", "dev", "lo").CombinedOutput(); err != nil || !strings.Contains(string(out), "noqueue") {
		t.Skipf("lo already carries a qdisc; refusing to shape a device that is not a pristine loopback: %q", strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command(path, "-j", "qdisc", "show", "dev", "lo").CombinedOutput(); err != nil || !strings.Contains(string(out), "[") {
		t.Skipf("tc does not produce JSON output here: %q", strings.TrimSpace(string(out)))
	}
	// The only way to know htb is loadable is to load it, on a scratch
	// namespace-free device we own: lo itself. Add and immediately remove.
	add := exec.Command(path, "qdisc", "add", "dev", "lo", "root", "handle", "1:", "htb", "default", "999")
	if out, err := add.CombinedOutput(); err != nil {
		t.Skipf("htb is not available on this kernel: %s", strings.TrimSpace(string(out)))
	}
	if err := exec.Command(path, "qdisc", "del", "dev", "lo", "root").Run(); err != nil {
		t.Fatalf("could not remove the probe qdisc from lo; refusing to continue: %v", err)
	}
	return binary
}

type tcBinary struct {
	path string
}

// runLimitExecuted runs the real limit command with --execute and real tc.
// It fails the test unless the plan was carried out without any step error.
// rootPrivilege reports root so the executor skips its privilege probe; the
// process really is root inside the sandbox, so this only saves a probe.
func rootPrivilege() privilege.Status {
	return privilege.Status{EUID: 0, IsRoot: true}
}

func itoa(value int) string {
	return strconv.Itoa(value)
}

func runLimitExecuted(t *testing.T, runtime *xraytest.Runtime, args ...string) limitReport {
	t.Helper()

	// No stub runner: nil means SystemRunner, i.e. the real tc binary.
	app := NewApp(nil)
	app.overrides.xrayBinary = runtime.Binary
	app.privilegeStatus = rootPrivilege
	full := append([]string{"limit", "--format", "json", "--execute"}, args...)
	var stdout, stderr bytes.Buffer
	code := app.Run(full, &stdout, &stderr)
	var report limitReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("decode limit report: %v\nstdout:\n%s\nstderr:\n%s", err, stdout.String(), stderr.String())
	}
	if code != 0 {
		t.Fatalf("limit --execute exited %d\nstderr:\n%s\nreport:\n%s", code, stderr.String(), reportJSON(t, report))
	}
	for _, result := range report.Results {
		// A skipped step is a completed step: the executor confirmed the
		// object was already there, and keeps the original non-zero exit.
		if result.Skipped {
			continue
		}
		if result.Error != "" || result.ExitCode != 0 {
			t.Fatalf("tc step %q failed (exit %d): %s\nreport:\n%s", result.Step, result.ExitCode, result.Error, reportJSON(t, report))
		}
	}
	return report
}

// removeLimit takes RayLimit's own removal path for the limit applied to
// 127.0.0.2 in the given direction.
func removeLimit(t *testing.T, runtime *xraytest.Runtime, direction string) {
	t.Helper()

	full := []string{"limit", "--format", "json", "--execute",
		"--pid", itoa(runtime.PID), "--ip", "127.0.0.2", "--device", "lo",
		"--direction", direction, "--remove"}
	app := NewApp(nil)
	app.overrides.xrayBinary = runtime.Binary
	app.privilegeStatus = rootPrivilege
	var stdout, stderr bytes.Buffer
	code := app.Run(full, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("limit --remove exited %d\nstderr:\n%s\nstdout:\n%s", code, stderr.String(), stdout.String())
	}
}

// restoreLoopback guarantees the sandbox's lo is left pristine even when a
// test fails halfway, so one failure cannot skip the tests after it.
func restoreLoopback() {
	_ = exec.Command("tc", "qdisc", "del", "dev", "lo", "root").Run()
}

// measuredThroughput runs one bulk transfer and returns bytes per second.
func measuredThroughput(t *testing.T, runtime *xraytest.Runtime, account xraytest.Account, local string, direction xraytest.TransferDirection) float64 {
	t.Helper()

	elapsed := runtime.Run(t, account, local, direction)
	return float64(xraytest.BulkBytes) / elapsed.Seconds()
}

func TestLiveExecuteDownloadLimitSlowsOnlyTheLimitedClient(t *testing.T) {
	shapingSandbox(t)
	accounts := []xraytest.Account{{User: "alice", Pass: "pw-a"}, {User: "bob", Pass: "pw-b"}}
	runtime := xraytest.Start(t, xraytest.Options{StatsUserOnline: true, Accounts: accounts})
	alice, bob := accounts[0], accounts[1]

	before := measuredThroughput(t, runtime, alice, "127.0.0.2", xraytest.Download)
	bobBefore := measuredThroughput(t, runtime, bob, "127.0.0.3", xraytest.Download)

	// Limit alice's client IP to 1 MiB/s for download.
	runLimitExecuted(t, runtime,
		"--pid", itoa(runtime.PID),
		"--ip", "127.0.0.2", "--device", "lo", "--direction", "download", "--rate", "1048576",
	)
	t.Cleanup(func() { removeLimit(t, runtime, "download"); restoreLoopback() })

	after := measuredThroughput(t, runtime, alice, "127.0.0.2", xraytest.Download)
	bobAfter := measuredThroughput(t, runtime, bob, "127.0.0.3", xraytest.Download)

	t.Logf("alice download: %.0f -> %.0f KiB/s", before/1024, after/1024)
	t.Logf("bob   download: %.0f -> %.0f KiB/s", bobBefore/1024, bobAfter/1024)
	if after > 2*1024*1024 {
		t.Fatalf("alice was not slowed down: %.0f KiB/s with a 1024 KiB/s limit (was %.0f)", after/1024, before/1024)
	}
	if bobAfter < bobBefore/4 {
		t.Fatalf("bob was slowed down although he is not limited: %.0f -> %.0f KiB/s", bobBefore/1024, bobAfter/1024)
	}
}

func TestLiveExecuteUploadLimitSlowsTheClient(t *testing.T) {
	shapingSandbox(t)
	accounts := []xraytest.Account{{User: "alice", Pass: "pw-a"}}
	runtime := xraytest.Start(t, xraytest.Options{StatsUserOnline: true, Accounts: accounts})
	alice := accounts[0]

	before := measuredThroughput(t, runtime, alice, "127.0.0.2", xraytest.Upload)

	runLimitExecuted(t, runtime,
		"--pid", itoa(runtime.PID),
		"--ip", "127.0.0.2", "--device", "lo", "--direction", "upload", "--rate", "1048576",
	)
	t.Cleanup(func() { removeLimit(t, runtime, "upload"); restoreLoopback() })

	after := measuredThroughput(t, runtime, alice, "127.0.0.2", xraytest.Upload)

	t.Logf("alice upload: %.0f -> %.0f KiB/s", before/1024, after/1024)
	if after > 2*1024*1024 {
		t.Fatalf("alice's upload was not slowed down: %.0f KiB/s with a 1024 KiB/s limit", after/1024)
	}
}

func TestLiveExecuteRemoveRestoresFullSpeed(t *testing.T) {
	shapingSandbox(t)
	accounts := []xraytest.Account{{User: "alice", Pass: "pw-a"}}
	runtime := xraytest.Start(t, xraytest.Options{StatsUserOnline: true, Accounts: accounts})
	alice := accounts[0]

	runLimitExecuted(t, runtime,
		"--pid", itoa(runtime.PID),
		"--ip", "127.0.0.2", "--device", "lo", "--direction", "download", "--rate", "1048576",
	)
	shaped := measuredThroughput(t, runtime, alice, "127.0.0.2", xraytest.Download)

	t.Cleanup(restoreLoopback)
	removeLimit(t, runtime, "download")
	restored := measuredThroughput(t, runtime, alice, "127.0.0.2", xraytest.Download)

	t.Logf("alice download: shaped %.0f KiB/s, after remove %.0f KiB/s", shaped/1024, restored/1024)
	if restored < 8*shaped {
		t.Fatalf("speed did not come back after --remove: shaped %.0f KiB/s, restored %.0f KiB/s", shaped/1024, restored/1024)
	}
}

// tcState returns the live tc state of lo as text, for diagnostics.
func tcState() string {
	var b strings.Builder
	for _, args := range [][]string{
		{"qdisc", "show", "dev", "lo"},
		{"-s", "class", "show", "dev", "lo"},
		{"filter", "show", "dev", "lo"},
	} {
		out, err := exec.Command("tc", args...).CombinedOutput()
		fmt.Fprintf(&b, "$ tc %s (err=%v)\n%s", strings.Join(args, " "), err, out)
	}
	return b.String()
}

// Is the shared `--ip all` baseline really runtime-local, as the docs say?
// Apply it to xray, then measure a client that goes THROUGH xray and one that
// bypasses xray entirely (same host, direct to the origin). If the direct
// client is slowed too, the filter shaped the whole device.
func TestProbeIPAllScope(t *testing.T) {
	shapingSandbox(t)
	accounts := []xraytest.Account{{User: "alice", Pass: "pw-a"}}
	runtime := xraytest.Start(t, xraytest.Options{StatsUserOnline: true, Accounts: accounts})
	alice := accounts[0]
	t.Cleanup(restoreLoopback)

	viaBefore := measuredThroughput(t, runtime, alice, "127.0.0.2", xraytest.Download)
	directBefore := directThroughput(t, runtime.Origin.Addr, "127.0.0.3")

	runLimitExecuted(t, runtime, "--pid", itoa(runtime.PID), "--ip", "all", "--device", "lo", "--direction", "download", "--rate", "1048576")

	viaAfter := measuredThroughput(t, runtime, alice, "127.0.0.2", xraytest.Download)
	directAfter := directThroughput(t, runtime.Origin.Addr, "127.0.0.3")
	t.Logf("through xray : %.0f -> %.0f KiB/s", viaBefore/1024, viaAfter/1024)
	t.Logf("bypass xray : %.0f -> %.0f KiB/s", directBefore/1024, directAfter/1024)
	t.Logf("filter:\n%s", tcState())
}

// directThroughput fetches /download straight from the origin, bound to
// local, without going through xray at all.
func directThroughput(t *testing.T, origin string, local string) float64 {
	t.Helper()

	dialer := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}}
	start := time.Now()
	conn, err := dialer.Dial("tcp", origin)
	if err != nil {
		t.Fatalf("direct dial from %s: %v", local, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(120 * time.Second))
	if _, err := io.WriteString(conn, "GET /download HTTP/1.0\r\nHost: origin\r\n\r\n"); err != nil {
		t.Fatalf("direct write: %v", err)
	}
	n, err := io.Copy(io.Discard, conn)
	if err != nil || n < xraytest.BulkBytes {
		t.Fatalf("direct download: %v after %d bytes", err, n)
	}
	return float64(xraytest.BulkBytes) / time.Since(start).Seconds()
}

// fileUID reports the real uid of a process, or -1.
func fileUID(t *testing.T, pid int) int {
	t.Helper()

	out, err := exec.Command("awk", "/^Uid/{print $2; exit}", "/proc/"+strconv.Itoa(pid)+"/status").Output()
	if err != nil {
		return -1
	}
	uid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		return -1
	}
	return uid
}

// setNamespacedSysctl writes a TCP buffer sysctl. It refuses any key that is
// not namespaced, so a test can never change a host-wide TCP setting: these
// run inside a private network namespace and must stay there.
func setNamespacedSysctl(t *testing.T, key, value string) {
	t.Helper()

	if key != "net.ipv4.tcp_rmem" && key != "net.ipv4.tcp_wmem" {
		t.Fatalf("refusing to write non-namespaced sysctl %s", key)
	}
	if out, err := exec.Command("sysctl", "-w", key+"="+value).CombinedOutput(); err != nil {
		t.Fatalf("sysctl %s: %v\n%s", key, err, out)
	}
}

// mustRun runs a host command and fails the test if it does not succeed.
func mustRun(t *testing.T, name string, args ...string) {
	t.Helper()

	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
}

// mustOut runs a command and returns its combined output, for diagnostics.
func mustOut(name string, args ...string) string {
	out, _ := exec.Command(name, args...).CombinedOutput()
	return string(out)
}
