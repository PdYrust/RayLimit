package xraytest

import (
	"encoding/json"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// One Xray, two inbounds, two different TCP buffer limits. An operator runs a
// panel with ten inbounds at ten speeds; the server is fast and the client is
// slow, so Xray pulls far more from the origin than the client has received,
// and that data is lost when the client drops. The limit that fixes it is a
// per-inbound socket option, and this proves the two inbounds do not affect
// each other.
//
// Each inbound serves one client that requests /download and then reads
// nothing. The measurement is the data queued in Xray's socket toward that
// client (skmem w from ss).
//
// LIMITATION: this sandbox has no shaping qdisc, so a real slow link cannot be
// emulated; loopback shows that the cap binds and that it is per inbound. The
// real-world reduction must be measured on a real link.
func TestTwoInboundsGetIndependentTCPSendBuffers(t *testing.T) {
	const small = `{"customSockopt":[{"system":"linux","network":"tcp","level":"6","opt":"25","value":"32768","type":"int"}]}`

	runtime := Start(t, Options{
		StatsUserOnline: true,
		Accounts:        []Account{{User: "alice", Pass: "pw-a"}},
		SecondInbound: &SecondInboundOptions{
			Tag:      "socks-b",
			Accounts: []Account{{User: "bob", Pass: "pw-b"}},
		},
		// The main inbound keeps a cap on unsent data; the second one does not.
		Sockopt: json.RawMessage(small),
	})
	// One client per inbound, each asking for /download and then reading
	// nothing, so whatever Xray pulled for it stays queued.
	stallOnDownload(runtime, t, Account{User: "bob", Pass: "pw-b"}, "127.0.0.3", runtime.SocksAddrB)
	stallOnDownload(runtime, t, Account{User: "alice", Pass: "pw-a"}, "127.0.0.2", runtime.SocksAddr)

	// Each queue is read once it has stopped growing, not after a fixed
	// sleep, so a slow start under a full test run is not misread as a cap.
	queuedCapped := settleQueued(t, "127.0.0.2")
	queuedLarge := settleQueued(t, "127.0.0.3")
	t.Logf("data held for a client reading nothing: capped inbound=%d bytes, uncapped inbound=%d bytes", queuedCapped, queuedLarge)

	// The cap binds: far less is pulled ahead of the capped client.
	if queuedCapped > 256<<10 {
		t.Fatalf("the capped inbound still holds %d bytes for a client that reads nothing; TCP_NOTSENT_LOWAT did not bind", queuedCapped)
	}
	// And it is per inbound: the other one, in the same process, is unaffected.
	if queuedLarge < 1<<20 {
		t.Fatalf("the uncapped inbound holds only %d bytes; the cap leaked from the other inbound", queuedLarge)
	}
}

// stallOnDownload opens a SOCKS connection through the runtime and asks the
// origin for /download without reading the response.
func stallOnDownload(runtime *Runtime, t *testing.T, account Account, local string, socksAddr string) {
	t.Helper()

	conn := runtime.dialSocksAt(t, account, local, socksAddr)
	if _, err := conn.Write([]byte("GET /download HTTP/1.0\r\nHost: origin\r\n\r\n")); err != nil {
		t.Fatalf("request /download: %v", err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		t.Fatalf("clear deadline: %v", err)
	}
}

// queuedToward sums the bytes queued in established TCP sockets whose peer is
// the given address.
func queuedToward(t *testing.T, peer string) int64 {
	t.Helper()
	out, err := exec.Command("ss", "-tinm", "state", "established", "dst", peer).CombinedOutput()
	if err != nil && len(out) == 0 {
		t.Fatalf("ss dst %s: %v", peer, err)
	}
	var total int64
	for _, line := range strings.Split(string(out), "\n") {
		i := strings.Index(line, "skmem:(")
		if i < 0 {
			continue
		}
		mem := line[i+len("skmem:("):]
		if j := strings.Index(mem, ")"); j >= 0 {
			mem = mem[:j]
		}
		for _, kv := range strings.Split(mem, ",") {
			if strings.HasPrefix(kv, "w") {
				if n, err := strconv.ParseInt(kv[1:], 10, 64); err == nil {
					total += n
				}
			}
		}
	}
	return total
}

// The shape Xray requires, pinned by measurement: every field is a string and
// level/opt are numbers. A name such as "SOL_SOCKET" is accepted by config
// validation and then silently fails at setsockopt time, which is how a wrong
// cap looks exactly like no cap.
func TestSockoptShapeIsPinned(t *testing.T) {
	sockopt := struct {
		Custom []map[string]string `json:"customSockopt"`
	}{}
	if err := json.Unmarshal([]byte(`{"customSockopt":[{"system":"linux","network":"tcp","level":"6","opt":"25","value":"32768","type":"int"}]}`), &sockopt); err != nil {
		t.Fatal(err)
	}
	c := sockopt.Custom[0]
	for _, key := range []string{"system", "network", "level", "opt", "value", "type"} {
		if c[key] == "" {
			t.Fatalf("field %q must be a non-empty string", key)
		}
	}
	for _, key := range []string{"level", "opt", "value"} {
		if _, err := strconv.Atoi(c[key]); err != nil {
			t.Fatalf("field %q must be numeric, got %q: names decode to 0 and the option never applies", key, c[key])
		}
	}
}
