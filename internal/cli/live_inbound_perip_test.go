package cli

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/PdYrust/RayLimit/internal/xraytest"
)

// --inbound A --per-ip: every user of inbound A who is online gets their own
// class at the requested rate, and a user of inbound B is not touched. Real
// Xray (VLESS), real tc, inside an isolated netns.
func TestLiveExecuteInboundPerIPLimitsEachUserOfThatInbound(t *testing.T) {
	shapingSandbox(t)
	a := []xraytest.VLESSAccount{
		{Email: "alice", UUID: "11111111-1111-1111-1111-111111111111"},
		{Email: "bob", UUID: "22222222-2222-2222-2222-222222222222"},
	}
	b := []xraytest.VLESSAccount{{Email: "carol", UUID: "33333333-3333-3333-3333-333333333333"}}
	runtime := xraytest.StartVLESS(t, xraytest.Options{StatsUserOnline: true, SocketMark: 255}, []xraytest.VLESSInbound{
		{Tag: "A", Users: a},
		{Tag: "B", Users: b},
	})
	t.Cleanup(restoreLoopback)

	// keep everyone online so the evidence sees them
	keep := func(tag string, u xraytest.VLESSAccount, local string) *xraytest.Client {
		c := runtime.ConnectVLESS(t, tag, u, local)
		runtime.WaitOnline(t, u.Email)
		return c
	}
	_ = keep("A", a[0], "127.0.0.2")
	_ = keep("A", a[1], "127.0.0.3")
	_ = keep("B", b[0], "127.0.0.4")

	app := NewApp(nil)
	app.overrides.xrayBinary = runtime.Binary
	app.privilegeStatus = rootPrivilege
	var stdout, stderr bytes.Buffer
	code := app.Run([]string{"limit", "--format", "json", "--execute", "--pid", itoa(runtime.PID), "--inbound", "A", "--per-ip", "--device", "lo", "--direction", "download", "--rate", itoa(1 << 20)}, &stdout, &stderr)
	var report limitReport
	_ = json.Unmarshal(stdout.Bytes(), &report)
	if code != 0 {
		t.Fatalf("limit --inbound A --per-ip exited %d\nstderr:\n%s", code, stderr.String())
	}
	if len(report.PerIPInboundUsers) != 2 || len(report.PerIPExpansion.ClientIPs) != 2 {
		t.Fatalf("expected A's two online users, got users %q ips %q", report.PerIPInboundUsers, report.PerIPExpansion.ClientIPs)
	}

	// each user of A downloads: each gets ~1 MiB/s, separately
	rate := func(tag string, u xraytest.VLESSAccount, local string) float64 {
		return float64(xraytest.BulkBytes) / runtime.RunVLESS(t, tag, u, local, xraytest.Download).Seconds()
	}
	alice := rate("A", a[0], "127.0.0.2")
	bob := rate("A", a[1], "127.0.0.3")
	carol := rate("B", b[0], "127.0.0.4")
	t.Logf("alice (A): %.0f KiB/s | bob (A): %.0f KiB/s | carol (B): %.0f KiB/s", alice/1024, bob/1024, carol/1024)

	for name, r := range map[string]float64{"alice": alice, "bob": bob} {
		if r > 2<<20 || r < 512<<10 {
			t.Fatalf("%s of inbound A should get ~1 MiB/s, got %.0f KiB/s\n%s", name, r/1024, tcState())
		}
	}
	if carol < 4<<20 {
		t.Fatalf("carol is on inbound B and must not be limited by A's per-IP limit, got %.0f KiB/s", carol/1024)
	}
	if alice < 1.5*bob/2 && bob < 1.5*alice/2 {
		t.Logf("note: alice and bob run concurrently on the same link; rates %.0f vs %.0f KiB/s", alice/1024, bob/1024)
	}
}
