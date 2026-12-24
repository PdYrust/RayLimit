package xraytest

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// VLESSAccount is one user of a VLESS inbound. VLESS identifies users by a
// UUID; the email is what Xray's stats API reports them under.
type VLESSAccount struct {
	Email string
	UUID  string
}

// VLESSInbound describes a VLESS inbound to add to the runtime. VLESS
// inbounds are what real deployments run, and unlike SOCKS they are a
// UserManager, which is what lets Xray answer "which users does this
// inbound have".
type VLESSInbound struct {
	Tag   string
	Users []VLESSAccount
}

// AddVLESSInbound requests VLESS inbounds on the next Start.
type AddVLESSInbound struct {
	Inbounds []VLESSInbound
}

// VLESSRuntime is a real Xray-core with VLESS inbounds.
type VLESSRuntime struct {
	*Runtime
	// VLESS is the tag -> listening address of every VLESS inbound.
	VLESS map[string]string
}

// StartVLESS launches a real Xray-core whose client-facing inbounds are VLESS.
func StartVLESS(t *testing.T, opts Options, vless []VLESSInbound) *VLESSRuntime {
	t.Helper()

	if len(vless) == 0 {
		t.Fatal("StartVLESS needs at least one VLESS inbound")
	}
	opts.vlessInbounds = vless
	runtime := Start(t, opts)
	vr := &VLESSRuntime{Runtime: runtime, VLESS: map[string]string{}}
	for _, in := range vless {
		vr.VLESS[in.Tag] = runtime.vlessAddr[in.Tag]
	}
	return vr
}

// RunVLESS downloads or uploads through the runtime's VLESS inbound as the
// given user, from the given client source address, and returns how long it took.
func (vr *VLESSRuntime) RunVLESS(t *testing.T, inboundTag string, user VLESSAccount, local string, direction TransferDirection) time.Duration {
	t.Helper()

	request := "GET /download HTTP/1.0\r\nHost: origin\r\n\r\n"
	if direction == Upload {
		request = fmt.Sprintf("POST /upload HTTP/1.0\r\nHost: origin\r\nContent-Length: %d\r\n\r\n", BulkBytes)
	}
	conn := vr.dialVLESS(t, inboundTag, user, local, []byte(request))
	defer conn.Close()
	return vr.runConn(t, conn, direction)
}

// DownloadForVLESS downloads through the VLESS inbound for at most d, then
// hangs up, and returns how many body bytes the client received.
func (vr *VLESSRuntime) DownloadForVLESS(t *testing.T, inboundTag string, user VLESSAccount, local string, d time.Duration) int64 {
	t.Helper()

	const request = "GET /download HTTP/1.0\r\nHost: origin\r\n\r\n"
	conn := vr.dialVLESS(t, inboundTag, user, local, []byte(request))
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(d))
	_ = ReadVLESSHeader(conn)
	n, _ := io.Copy(io.Discard, conn)
	return n
}

// ConnectVLESS opens a long-lived stream as the given user through the given
// VLESS inbound and returns it. Xray reports the user online while it is open.
func (vr *VLESSRuntime) ConnectVLESS(t *testing.T, inboundTag string, user VLESSAccount, local string) *Client {
	t.Helper()

	conn := vr.dialVLESS(t, inboundTag, user, local, []byte("GET /stream HTTP/1.0\r\nHost: origin\r\n\r\n"))
	closed := make(chan struct{})
	client := &Client{conn: conn, closed: closed, Closed: closed}
	t.Cleanup(client.Close)
	go func() {
		_, _ = io.Copy(io.Discard, conn)
		close(closed)
	}()
	return client
}

// dialVLESS opens a VLESS stream into the runtime as the user, from local.
func (vr *VLESSRuntime) dialVLESS(t *testing.T, inboundTag string, user VLESSAccount, local string, firstPayload []byte) net.Conn {
	t.Helper()

	addr, ok := vr.VLESS[inboundTag]
	if !ok {
		t.Fatalf("no VLESS inbound with tag %q; have %v", inboundTag, vr.VLESS)
	}
	conn, err := DialVLESS(addr, user.UUID, local, vr.Origin.Addr, firstPayload)
	if err != nil {
		t.Fatalf("vless dial into %q as %q from %s: %v\nserver log:\n%s", inboundTag, user.Email, local, err, vr.Logs())
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

// InboundUsers returns the users Xray reports for one inbound tag.
func (vr *VLESSRuntime) InboundUsers(t *testing.T, tag string) ([]string, error) {
	t.Helper()

	out, err := vr.API("inbounduser", "-tag="+tag)
	if err != nil {
		return nil, err
	}
	var response struct {
		Users []struct {
			Email string `json:"email"`
		} `json:"users"`
	}
	if err := json.Unmarshal([]byte(out), &response); err != nil {
		return nil, fmt.Errorf("decode inbounduser for %q: %w", tag, err)
	}
	emails := make([]string, 0, len(response.Users))
	for _, u := range response.Users {
		emails = append(emails, u.Email)
	}
	slices.Sort(emails)
	return emails, nil
}

// runConn performs one bulk transfer over an already-open stream.
func (vr *VLESSRuntime) runConn(t *testing.T, conn net.Conn, direction TransferDirection) time.Duration {
	t.Helper()

	if err := conn.SetDeadline(time.Now().Add(120 * time.Second)); err != nil {
		t.Fatalf("deadline: %v", err)
	}
	start := time.Now()
	if direction == Download {
		if err := ReadVLESSHeader(conn); err != nil {
			t.Fatalf("vless header: %v\nserver log:\n%s", err, vr.Logs())
		}
		n, err := io.Copy(io.Discard, conn)
		if err != nil || n < BulkBytes {
			t.Fatalf("download: %v after %d bytes\n--- server log ---\n%s", err, n, vr.Logs())
		}
		return time.Since(start)
	}
	chunk := make([]byte, 64*1024)
	for sent := 0; sent < BulkBytes; {
		n := min(len(chunk), BulkBytes-sent)
		if _, err := conn.Write(chunk[:n]); err != nil {
			t.Fatalf("upload after %d bytes: %v", sent, err)
		}
		sent += n
	}
	// The reply (and with it the VLESS response header) only comes once the
	// origin has the whole body.
	if err := ReadVLESSHeader(conn); err != nil {
		t.Fatalf("vless header after upload: %v\nserver log:\n%s", err, vr.Logs())
	}
	response, err := io.ReadAll(conn)
	if err != nil || !strings.Contains(string(response), "uploaded="+strconv.Itoa(BulkBytes)) {
		t.Fatalf("origin did not receive the full upload: %v %q", err, response)
	}
	return time.Since(start)
}
