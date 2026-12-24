package xraytest

import (
	"slices"
	"testing"
)

func vlessFixture(t *testing.T) (*VLESSRuntime, []VLESSAccount, []VLESSAccount) {
	t.Helper()

	a := []VLESSAccount{
		{Email: "alice", UUID: "11111111-1111-1111-1111-111111111111"},
		{Email: "bob", UUID: "22222222-2222-2222-2222-222222222222"},
	}
	b := []VLESSAccount{{Email: "carol", UUID: "33333333-3333-3333-3333-333333333333"}}
	runtime := StartVLESS(t, Options{StatsUserOnline: true, SocketMark: 255}, []VLESSInbound{
		{Tag: "A", Users: a},
		{Tag: "B", Users: b},
	})
	t.Cleanup(runtime.Close)
	return runtime, a, b
}

// The harness plays a real VLESS client (a second Xray) against the runtime.
// This pins what the per-inbound limits are built on: Xray answers which
// users an inbound has, a user can enter through that inbound, and the
// online-IP evidence names that user.
func TestVLESSRuntimeListsUsersPerInboundAndSeesThemOnline(t *testing.T) {
	runtime, a, b := vlessFixture(t)

	if users, err := runtime.InboundUsers(t, "A"); err != nil || !slices.Equal(users, []string{"alice", "bob"}) {
		t.Fatalf("inbound A users = %q, %v", users, err)
	}
	if users, err := runtime.InboundUsers(t, "B"); err != nil || !slices.Equal(users, []string{"carol"}) {
		t.Fatalf("inbound B users = %q, %v", users, err)
	}

	alice := runtime.ConnectVLESS(t, "A", a[0], "127.0.0.2")
	defer func() {
		if t.Failed() {
			t.Logf("server log:\n%s", runtime.Logs())
		}
	}()
	if ips := runtime.WaitOnline(t, "alice"); !slices.Equal(ips, []string{"127.0.0.2"}) {
		t.Fatalf("alice online IPs = %q", ips)
	}
	carol := runtime.ConnectVLESS(t, "B", b[0], "127.0.0.3")
	if ips := runtime.WaitOnline(t, "carol"); !slices.Equal(ips, []string{"127.0.0.3"}) {
		t.Fatalf("carol online IPs = %q", ips)
	}
	alice.Close()
	carol.Close()
}

func TestVLESSRuntimeProxiesBulkTraffic(t *testing.T) {
	runtime, a, _ := vlessFixture(t)

	if elapsed := runtime.RunVLESS(t, "A", a[0], "127.0.0.2", Download); elapsed <= 0 {
		t.Fatalf("download took %s", elapsed)
	}
	if elapsed := runtime.RunVLESS(t, "A", a[1], "127.0.0.3", Upload); elapsed <= 0 {
		t.Fatalf("upload took %s", elapsed)
	}
}
