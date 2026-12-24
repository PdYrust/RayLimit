package xraytest

import (
	"encoding/json"
	"net"
	"testing"
	"time"
)

// Upload is data the client sends and Xray forwards to the origin. It leaves
// Xray on the OUTBOUND socket, and the inbound's cap never reaches that
// socket: with the cap on the inbound alone the origin-facing queue is the
// same 2.5 MB as with no cap at all. The cap has to be on the outbound.
//
// Only the socket whose peer is the sink is measured, which is Xray's
// connection to the origin: the test client has a send queue of its own,
// several megabytes while it streams, and summing it in made the cap look
// ineffective. (Xray is the only process that connects to the sink; the sink
// itself never sends, so the one socket with bytes queued is Xray's.)
//
// LIMITATION: loopback only shows that the cap binds and where. How much it
// saves on a real link with a slow origin must be measured there.
func TestUploadIsBoundedOnlyWhenTheOutboundCarriesTheCap(t *testing.T) {
	const (
		cap   = `{"customSockopt":[{"system":"linux","network":"tcp","level":"6","opt":"25","value":"32768","type":"int"}]}`
		bound = 256 << 10
	)
	for _, tc := range []struct {
		name              string
		inbound, outbound string
	}{
		{"cap on inbound only", cap, "{}"},
		{"cap on inbound and outbound", cap, cap},
	} {
		runtime := Start(t, Options{Sockopt: json.RawMessage(tc.inbound), OutboundSockopt: json.RawMessage(tc.outbound)})
		sink := acceptWithoutReading(t)
		client := streamUpload(t, runtime, sink.Addr().String())
		time.Sleep(1500 * time.Millisecond)
		toOrigin := queuedToward(t, sink.Addr().String())
		t.Logf("%-30s Xray Send-Q toward the origin: %9d", tc.name, toOrigin)
		_ = client.Close()

		if tc.outbound == "{}" {
			// The control: the inbound cap alone must leave the queue large,
			// or the two cases cannot be told apart.
			if toOrigin < bound {
				t.Fatalf("with the cap on the inbound only the origin-facing queue is just %d bytes, so this test can no longer show that the inbound cap is not enough", toOrigin)
			}
			continue
		}
		if toOrigin > bound {
			t.Errorf("%s: Xray holds %d bytes toward the origin; upload is not bounded until the outbound carries the cap", tc.name, toOrigin)
		}
	}
}

func acceptWithoutReading(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		var held []net.Conn
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			held = append(held, c)
		}
	}()
	return l
}

// streamUpload dials SOCKS by hand toward target and streams a body without
// reading the response. Closing the returned connection ends the stream.
func streamUpload(t *testing.T, runtime *Runtime, target string) net.Conn {
	t.Helper()
	dialer := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}}
	conn, err := dialer.Dial("tcp", runtime.SocksAddr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := socks5Handshake(conn, Account{User: "alice", Pass: "pw-a"}, target); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Time{})
	_, _ = conn.Write([]byte("POST /upload HTTP/1.0\r\nHost: origin\r\nContent-Length: 1073741824\r\n\r\n"))
	body := make([]byte, 64<<10)
	go func() {
		for {
			if _, err := conn.Write(body); err != nil {
				return
			}
		}
	}()
	return conn
}
