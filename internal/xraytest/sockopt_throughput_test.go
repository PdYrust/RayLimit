package xraytest

import (
	"encoding/json"
	"testing"
	"time"
)

// A small TCP_NOTSENT_LOWAT must not cost throughput: the cap is there to cut
// the data held for a stalled client, and it is useless if it slows everyone
// else down. The same /download is timed with no cap and with four caps; any
// real throttling would show as a time far above the uncapped one.
//
// TCP_NOTSENT_LOWAT only tells the writer earlier that data is still queued;
// it does not shrink the TCP window, which is why even a 32K cap leaves the
// transfer time unchanged. SO_SNDBUF is a different option and would.
//
// LIMITATION: loopback has almost no delay, so this is the friendliest case
// for a small cap. It proves the cap does not throttle by itself, not that
// any size is free on a link with real RTT.
func TestSmallNotsentLowatDoesNotCostThroughput(t *testing.T) {
	uncapped := fastestDownload(t, "")
	for _, value := range []string{"32768", "131072", "524288"} {
		capped := fastestDownload(t, value)
		// The transfer runs for ~1s; a real throttle (like SO_SNDBUF=8192)
		// pushes it to ~10s. Allow generous room for scheduling jitter when
		// all packages run in parallel while still catching any real slowdown.
		if capped > uncapped*2 {
			t.Fatalf("TCP_NOTSENT_LOWAT=%s made the download much slower: %v with the cap, %v without", value, capped, uncapped)
		}
		t.Logf("TCP_NOTSENT_LOWAT=%-7s fastest download %v (uncapped %v)", value, capped, uncapped)
	}
}

// fastestDownload times the harness /download through an inbound whose
// customSockopt carries TCP_NOTSENT_LOWAT=value; an empty value leaves the
// default. The best of three runs is returned.
func fastestDownload(t *testing.T, value string) time.Duration {
	t.Helper()
	var opts Options
	if value != "" {
		raw, err := json.Marshal(map[string]any{"customSockopt": []map[string]string{{
			"system": "linux", "network": "tcp", "level": "6", "opt": "25", "value": value, "type": "int",
		}}})
		if err != nil {
			t.Fatal(err)
		}
		opts.Sockopt = raw
	}
	var best time.Duration
	for i := 0; i < 3; i++ {
		runtime := Start(t, opts)
		d := runtime.Run(t, Account{User: "alice", Pass: "pw-a"}, "127.0.0.2", Download)
		runtime.Close()
		if best == 0 || d < best {
			best = d
		}
	}
	return best
}

// SO_SNDBUF is the option an operator might reach for instead, and it is the
// wrong one: a hard send buffer throttles. The same transfer that takes ~1s
// with no cap or with TCP_NOTSENT_LOWAT takes about ten times as long with a
// hard SO_SNDBUF of 8192. This is why the Buffer section recommends
// TCP_NOTSENT_LOWAT and never SO_SNDBUF.
//
// LIMITATION: loopback only; the ratio on a real link differs, but the
// direction does not.
func TestHardSendBufferThrottlesWhereNotsentLowatDoesNot(t *testing.T) {
	uncapped := fastestDownload(t, "")
	raw, err := json.Marshal(map[string]any{"customSockopt": []map[string]string{{
		"system": "linux", "network": "tcp", "level": "1", "opt": "7", "value": "8192", "type": "int",
	}}})
	if err != nil {
		t.Fatal(err)
	}
	runtime := Start(t, Options{Sockopt: raw})
	throttled := runtime.Run(t, Account{User: "alice", Pass: "pw-a"}, "127.0.0.2", Download)
	runtime.Close()
	t.Logf("SO_SNDBUF=8192: %v   uncapped: %v   ratio: %.1fx", throttled, uncapped, float64(throttled)/float64(uncapped))
	if throttled < 3*uncapped {
		t.Fatalf("SO_SNDBUF=8192 took %v against %v uncapped; it no longer throttles, so the docs must stop saying it does", throttled, uncapped)
	}
}
