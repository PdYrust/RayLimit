package cli

import (
	"bytes"
	"testing"

	"github.com/PdYrust/RayLimit/internal/xraytest"
)

func removeInbound(t *testing.T, runtime *xraytest.Runtime, tag string, direction string) {
	t.Helper()

	app := NewApp(nil)
	app.overrides.xrayBinary = runtime.Binary
	app.privilegeStatus = rootPrivilege
	var stdout, stderr bytes.Buffer
	if code := app.Run([]string{"limit", "--format", "json", "--execute", "--pid", itoa(runtime.PID), "--inbound", tag, "--device", "lo", "--direction", direction, "--remove"}, &stdout, &stderr); code != 0 {
		t.Errorf("cleanup: limit --inbound %s --remove exited %d\nstderr:\n%s\nstdout:\n%s", tag, code, stderr.String(), stdout.String())
	}
	restoreLoopback()
}

// Two inbounds, two speeds: every client of inbound "fast" gets 4 MiB/s,
// every client of inbound "slow" gets 1 MiB/s. RayLimit tells them apart by
// the inbound's listening port (nft marks it, tc shapes the mark), so the
// client app and the Xray config need nothing beyond distinct ports.
func TestLiveExecuteInboundLimitsEachInboundAtItsOwnSpeed(t *testing.T) {
	shapingSandbox(t)
	accounts := []xraytest.Account{{User: "alice", Pass: "pw-a"}}
	runtime := xraytest.Start(t, xraytest.Options{
		StatsUserOnline: true,
		Accounts:        accounts,
		SecondInbound:   &xraytest.SecondInboundOptions{Tag: "slow", Accounts: accounts},
	})
	alice := accounts[0]
	t.Cleanup(restoreLoopback)
	fast, slow := runtime.SocksAddr, runtime.SocksAddrB

	runLimitExecuted(t, runtime, "--pid", itoa(runtime.PID), "--inbound", "socks-in", "--device", "lo", "--direction", "download", "--rate", itoa(4<<20))
	t.Cleanup(func() { removeInbound(t, runtime, "socks-in", "download") })
	runLimitExecuted(t, runtime, "--pid", itoa(runtime.PID), "--inbound", "slow", "--device", "lo", "--direction", "download", "--rate", itoa(1<<20))
	t.Cleanup(func() { removeInbound(t, runtime, "slow", "download") })

	viaFast := float64(xraytest.BulkBytes) / runtime.RunVia(t, alice, "127.0.0.2", fast, xraytest.Download).Seconds()
	viaSlow := float64(xraytest.BulkBytes) / runtime.RunVia(t, alice, "127.0.0.2", slow, xraytest.Download).Seconds()
	t.Logf("inbound socks-in (limit 4096 KiB/s): client got %.0f KiB/s", viaFast/1024)
	t.Logf("inbound slow      (limit 1024 KiB/s): client got %.0f KiB/s", viaSlow/1024)

	if viaFast > 6<<20 || viaFast < 2<<20 {
		t.Fatalf("fast inbound should run near 4 MiB/s, got %.0f KiB/s\n%s", viaFast/1024, tcState())
	}
	if viaSlow > 2<<20 || slow == "" || viaSlow < 512<<10 {
		t.Fatalf("slow inbound should run near 1 MiB/s, got %.0f KiB/s\n%s", viaSlow/1024, tcState())
	}
	if viaFast < 2*viaSlow {
		t.Fatalf("the two inbounds did not get different speeds: fast %.0f vs slow %.0f KiB/s", viaFast/1024, viaSlow/1024)
	}
}

// One email present on two inbounds with different limits. The inbound limit
// keys on the listening port, not on the user, so each of the user's
// connections is shaped by the inbound it entered through: A at 4 MiB/s,
// B at 1 MiB/s, and the user's total is their sum. Nothing breaks and no
// limit leaks from one inbound to the other.
func TestLiveExecuteSameUserOnTwoInboundsGetsEachInboundsLimit(t *testing.T) {
	shapingSandbox(t)
	accounts := []xraytest.Account{{User: "alice", Pass: "pw-a"}}
	runtime := xraytest.Start(t, xraytest.Options{
		StatsUserOnline: true,
		Accounts:        accounts,
		SecondInbound:   &xraytest.SecondInboundOptions{Tag: "slow", Accounts: accounts}, // same user again
	})
	alice := accounts[0]
	t.Cleanup(restoreLoopback)
	fast, slow := runtime.SocksAddr, runtime.SocksAddrB

	runLimitExecuted(t, runtime, "--pid", itoa(runtime.PID), "--inbound", "socks-in", "--device", "lo", "--direction", "download", "--rate", itoa(4<<20))
	t.Cleanup(func() { removeInbound(t, runtime, "socks-in", "download") })
	runLimitExecuted(t, runtime, "--pid", itoa(runtime.PID), "--inbound", "slow", "--device", "lo", "--direction", "download", "--rate", itoa(1<<20))
	t.Cleanup(func() { removeInbound(t, runtime, "slow", "download") })

	viaFast := float64(xraytest.BulkBytes) / runtime.RunVia(t, alice, "127.0.0.2", fast, xraytest.Download).Seconds()
	viaSlow := float64(xraytest.BulkBytes) / runtime.RunVia(t, alice, "127.0.0.2", slow, xraytest.Download).Seconds()
	t.Logf("same user via inbound A (4 MiB/s): %.0f KiB/s", viaFast/1024)
	t.Logf("same user via inbound B (1 MiB/s): %.0f KiB/s", viaSlow/1024)

	if viaFast > 6<<20 || viaFast < 2<<20 {
		t.Fatalf("inbound A should give ~4 MiB/s, got %.0f KiB/s", viaFast/1024)
	}
	if viaSlow > 2<<20 || viaSlow < 512<<10 {
		t.Fatalf("inbound B should give ~1 MiB/s, got %.0f KiB/s", viaSlow/1024)
	}
}

// Same email on two inbounds: each connection is shaped by the inbound it
// entered through. The inbound limit keys on the listening port, not on the
// user, so one user on both inbounds gets A's limit on the A connection and
// B's limit on the B connection. Nothing breaks, nothing leaks.
func TestLiveExecuteSameUserOnTwoInbounds(t *testing.T) {
	shapingSandbox(t)
	accounts := []xraytest.Account{{User: "alice", Pass: "pw-a"}}
	runtime := xraytest.Start(t, xraytest.Options{
		StatsUserOnline: true,
		Accounts:        accounts,
		SecondInbound:   &xraytest.SecondInboundOptions{Tag: "slow", Accounts: accounts},
	})
	alice := accounts[0]
	t.Cleanup(restoreLoopback)
	fast, slow := runtime.SocksAddr, runtime.SocksAddrB

	runLimitExecuted(t, runtime, "--pid", itoa(runtime.PID), "--inbound", "socks-in", "--device", "lo", "--direction", "download", "--rate", itoa(4<<20))
	t.Cleanup(func() { removeInbound(t, runtime, "socks-in", "download") })
	runLimitExecuted(t, runtime, "--pid", itoa(runtime.PID), "--inbound", "slow", "--device", "lo", "--direction", "download", "--rate", itoa(1<<20))
	t.Cleanup(func() { removeInbound(t, runtime, "slow", "download") })

	viaFast := float64(xraytest.BulkBytes) / runtime.RunVia(t, alice, "127.0.0.2", fast, xraytest.Download).Seconds()
	viaSlow := float64(xraytest.BulkBytes) / runtime.RunVia(t, alice, "127.0.0.2", slow, xraytest.Download).Seconds()
	t.Logf("same user via inbound A (4 MiB/s): %.0f KiB/s", viaFast/1024)
	t.Logf("same user via inbound B (1 MiB/s): %.0f KiB/s", viaSlow/1024)

	if viaFast > 6<<20 || viaFast < 2<<20 {
		t.Fatalf("inbound A should give ~4 MiB/s, got %.0f KiB/s", viaFast/1024)
	}
	if viaSlow > 2<<20 || viaSlow < 512<<10 {
		t.Fatalf("inbound B should give ~1 MiB/s, got %.0f KiB/s", viaSlow/1024)
	}
}
