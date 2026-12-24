package xraytest

import (
	"encoding/json"
	"testing"
	"time"
)

// RayLimit decides from the config whether an inbound's queued-data cap is in
// force. That decision must match what Xray really does, or it reports a
// capped inbound as uncapped, or worse an uncapped one as safe. Each shape it
// distinguishes is driven through a real Xray here.
//
// LIMITATION: loopback has no delay, so this shows whether a cap binds at all,
// not how much it saves on a real link.
func TestWhichNotsentLowatShapesReallyBind(t *testing.T) {
	const (
		unbounded = 1 << 20 // an uncapped socket holds about 2.5 MB
		bound     = 256 << 10
	)
	cases := []struct {
		name    string
		sockopt string
		binds   bool
	}{
		{"numbers", `{"customSockopt":[{"system":"linux","network":"tcp","level":"6","opt":"25","value":"32768","type":"int"}]}`, true},
		// Xray compares system against its own name exactly: "Linux" is
		// skipped ("CustomSockopt system not match").
		{"system capitalised", `{"customSockopt":[{"system":"Linux","network":"tcp","level":"6","opt":"25","value":"32768","type":"int"}]}`, false},
		{"constant names", `{"customSockopt":[{"system":"linux","network":"tcp","level":"IPPROTO_TCP","opt":"TCP_NOTSENT_LOWAT","value":"32768","type":"int"}]}`, false},
		{"no network", `{"customSockopt":[{"system":"linux","level":"6","opt":"25","value":"32768","type":"int"}]}`, false},
		{"udp network", `{"customSockopt":[{"system":"linux","network":"udp","level":"6","opt":"25","value":"32768","type":"int"}]}`, false},
		{"wrong system", `{"customSockopt":[{"system":"darwin","network":"tcp","level":"6","opt":"25","value":"32768","type":"int"}]}`, false},
		{"padded fields", `{"customSockopt":[{"system":" linux ","network":"tcp","level":" 6","opt":"25 ","value":"32768","type":"int"}]}`, false},
	}
	for _, tc := range cases {
		held := heldForStalledClient(t, json.RawMessage(tc.sockopt))
		got := held < bound
		if got != tc.binds {
			t.Errorf("%s: cap binds = %v (held %d bytes), want %v", tc.name, got, held, tc.binds)
		}
		if !tc.binds && held < unbounded {
			t.Errorf("%s: the uncapped control held only %d; the measurement is not trustworthy", tc.name, held)
		}
		t.Logf("%-20s held for a stalled client: %8d bytes   binds: %v", tc.name, held, got)
	}
}

// heldForStalledClient starts an Xray whose main inbound carries sockopt, opens
// one client that requests /download and reads nothing, and returns the bytes
// queued in Xray's socket toward it.
//
// It waits for the queue to fill rather than for a fixed time: under a full
// parallel test run Xray can take a moment to start and pull, and a fixed
// sleep would then read a half-filled queue and call it a bound cap.
func heldForStalledClient(t *testing.T, sockopt json.RawMessage) int64 {
	t.Helper()
	runtime := Start(t, Options{Sockopt: sockopt})
	stallOnDownload(runtime, t, Account{User: "alice", Pass: "pw-a"}, "127.0.0.2", runtime.SocksAddr)
	return settleQueued(t, "127.0.0.2")
}

// settleQueued returns the bytes queued toward peer once the value has
// stopped growing. It waits for the queue instead of sleeping a fixed time:
// under a full parallel test run Xray can take a moment to start and pull,
// and a fixed sleep would read a half-filled queue and call it a bound cap.
//
// On loopback the queue fills within the first sample and then stays flat, so
// two equal samples half a second apart are enough; the deadline only bounds
// the wait if a socket never settles.
func settleQueued(t *testing.T, peer string) int64 {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	previous := int64(-1)
	for time.Now().Before(deadline) {
		held := queuedToward(t, peer)
		if held > 0 && held == previous {
			return held
		}
		previous = held
		time.Sleep(500 * time.Millisecond)
	}
	return max64(previous, 0)
}

func max64(a, b int64) int64 {
	if a > b {
		return a
	}
	return b
}
