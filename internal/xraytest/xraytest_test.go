package xraytest

import (
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"
)

// These tests prove the harness's own assumptions against a real Xray-core,
// so a change in Xray cannot silently turn downstream tests into no-ops.

func TestRuntimeReportsClientBoundToNonDefaultLoopbackAsOnline(t *testing.T) {
	runtime := Start(t, Options{StatsUserOnline: true})

	runtime.Connect(t, Account{User: "alice", Pass: "pw-a"}, "127.0.0.2")

	ips := runtime.WaitOnline(t, "alice")
	if !slices.Equal(ips, []string{"127.0.0.2"}) {
		t.Fatalf("expected alice online from 127.0.0.2, got %q", ips)
	}
	users, err := runtime.OnlineUsers()
	if err != nil {
		t.Fatalf("online users: %v", err)
	}
	// Xray reports the stats-map name, not the bare account name.
	if !slices.Equal(users, []string{"user>>>alice>>>online"}) {
		t.Fatalf("unexpected online user records: %q", users)
	}
}

func TestRuntimeIgnoresClientBoundToDefaultLoopback(t *testing.T) {
	runtime := Start(t, Options{StatsUserOnline: true})

	// The stream itself must succeed; only the online tracking is skipped.
	runtime.Connect(t, Account{User: "alice", Pass: "pw-a"}, "127.0.0.1")

	users, err := runtime.OnlineUsers()
	if err != nil {
		t.Fatalf("online users: %v", err)
	}
	if len(users) != 0 {
		t.Fatalf("expected no online users for a 127.0.0.1 client, got %q", users)
	}
	if ips, err := runtime.OnlineIPs("alice"); err == nil && len(ips) != 0 {
		t.Fatalf("expected no online IPs for a 127.0.0.1 client, got %q", ips)
	}
}

func TestRuntimeForgetsClientOnceItsStreamCloses(t *testing.T) {
	runtime := Start(t, Options{StatsUserOnline: true})

	client := runtime.Connect(t, Account{User: "alice", Pass: "pw-a"}, "127.0.0.2")
	runtime.WaitOnline(t, "alice")
	client.Close()
	<-client.Closed

	deadline := time.Now().Add(waitSlack)
	for {
		users, err := runtime.OnlineUsers()
		if err != nil {
			t.Fatalf("online users: %v", err)
		}
		if len(users) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("alice still online after her stream closed: %q", users)
		}
		sleepBriefly()
	}
}

func TestRuntimeWithoutOnlinePolicyReportsNoUsers(t *testing.T) {
	runtime := Start(t, Options{StatsUserOnline: false})

	runtime.Connect(t, Account{User: "alice", Pass: "pw-a"}, "127.0.0.2")

	// Give Xray time to register the stream if it were going to.
	sleepBriefly()
	sleepBriefly()
	users, err := runtime.OnlineUsers()
	if err != nil {
		t.Fatalf("online users: %v", err)
	}
	if len(users) != 0 {
		t.Fatalf("expected statsUserOnline=false to record nothing, got %q", users)
	}
}

func TestRuntimeStartsWithCustomAccounts(t *testing.T) {
	accounts := []Account{{User: "bob", Pass: "pw-b"}, {User: "carol", Pass: "pw-c"}}
	runtime := Start(t, Options{StatsUserOnline: true, Accounts: accounts})

	runtime.Connect(t, accounts[0], "127.0.0.2")
	runtime.Connect(t, accounts[1], "127.0.0.3")

	if ips := runtime.WaitOnline(t, "bob"); !slices.Equal(ips, []string{"127.0.0.2"}) {
		t.Fatalf("bob online IPs: %q", ips)
	}
	if ips := runtime.WaitOnline(t, "carol"); !slices.Equal(ips, []string{"127.0.0.3"}) {
		t.Fatalf("carol online IPs: %q", ips)
	}
}

// assertLookupSkips runs LookupBinary in a subtest and fails unless that
// subtest skipped. Skip calls runtime.Goexit, so the outcome has to be read
// from the subtest's cleanup: nothing after the Skip call runs, and t.Run
// reports true for a skipped subtest.
func assertLookupSkips(t *testing.T, name string) {
	t.Helper()

	skipped := false
	t.Run(name, func(t *testing.T) {
		t.Cleanup(func() { skipped = t.Skipped() })
		LookupBinary(t)
	})
	if !skipped {
		t.Fatalf("expected the lookup subtest to be skipped, got %q", lookupBinary().path)
	}
}

func TestLookupBinarySkipsWhenNoBinaryIsAvailable(t *testing.T) {
	// A relative name cannot resolve to an executable from a temp cwd, and
	// PATH is emptied, so neither lookup path can succeed.
	t.Setenv(BinaryEnv, "definitely-not-a-real-xray-binary")
	t.Setenv("PATH", t.TempDir())
	resetBinaryCache()

	assertLookupSkips(t, "no-binary-anywhere")
}

func TestLookupBinaryRejectsNonExecutableOverride(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-executable")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	t.Setenv(BinaryEnv, path)
	t.Setenv("PATH", t.TempDir())
	resetBinaryCache()

	assertLookupSkips(t, "non-executable-override")
}

func TestLookupBinaryAcceptsExecutableOverride(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xray")
	if err := os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write: %v", err)
	}
	t.Setenv(BinaryEnv, path)
	resetBinaryCache()
	// The cache is process-wide: hand it back with the real environment so
	// later tests do not start this stub instead of xray.
	t.Cleanup(resetBinaryCache)

	result := lookupBinary()
	if !result.ok || result.path != path {
		t.Fatalf("expected the executable override %q to be accepted, got %+v", path, result)
	}
}

// waitSlack bounds how long a client may linger in the online map after its
// stream closes; Xray removes it on context cancellation, which is quick.
const waitSlack = 3 * time.Second

func sleepBriefly() {
	time.Sleep(50 * time.Millisecond)
}

// resetBinaryCache forces the process-wide lookup to run again so tests can
// exercise the skip path with their own environment.
func resetBinaryCache() {
	binaryOnce = sync.Once{}
	binaryCached = binaryResult{}
}

// Restart models a service-manager restart: the old process goes away, a new
// one with a new PID serves the same config, and the origin stays up so the
// new process can still reach it.
func TestRestartYieldsANewProcessThatStillProxies(t *testing.T) {
	account := Account{User: "alice", Pass: "pw-a"}
	runtime := Start(t, Options{StatsUserOnline: true, Accounts: []Account{account}})

	oldPID := runtime.PID
	if elapsed := runtime.Run(t, account, "127.0.0.2", Download); elapsed <= 0 {
		t.Fatalf("first download took %s", elapsed)
	}

	restarted := runtime.Restart(t)
	if restarted.PID == oldPID {
		t.Fatalf("restart kept pid %d; the process was not replaced", oldPID)
	}
	if restarted.SocksAddr != runtime.SocksAddr || restarted.APIAddr != runtime.APIAddr {
		t.Fatalf("restart changed the addresses: socks %s->%s api %s->%s", runtime.SocksAddr, restarted.SocksAddr, runtime.APIAddr, restarted.APIAddr)
	}

	// The new process must proxy, and must still be observable through the API.
	if elapsed := restarted.Run(t, account, "127.0.0.2", Download); elapsed <= 0 {
		t.Fatalf("download after restart took %s", elapsed)
	}
	restarted.Connect(t, account, "127.0.0.3")
	if ips := restarted.WaitOnline(t, account.User); len(ips) == 0 {
		t.Fatalf("restarted xray reported no online IPs: %q", ips)
	}
}
