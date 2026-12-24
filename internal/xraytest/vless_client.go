package xraytest

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// VLESS over plain TCP, client side, the minimum a test needs: no TLS, no
// flow, no mux, TCP only. It exists because the user's source address has to
// be chosen per connection (Xray ignores a client coming from exactly
// 127.0.0.1 for online tracking) and a second Xray process cannot bind to a
// loopback address other than through SO_BINDTODEVICE.
//
// Request layout (Xray-core proxy/vless/encoding):
//
//	version(1) | uuid(16) | addons-len(1) | addons | command(1) | port(2) |
//	addr-type(1) | addr | payload
//
// Response: version(1) | addons-len(1) | addons | data

const vlessVersion byte = 0

// parseUUID turns the dashed form into 16 raw bytes.
func parseUUID(id string) ([16]byte, error) {
	var raw [16]byte
	hexOnly := make([]byte, 0, 32)
	for _, c := range []byte(id) {
		if c == '-' {
			continue
		}
		hexOnly = append(hexOnly, c)
	}
	b, err := hex.DecodeString(string(hexOnly))
	if err != nil || len(b) != 16 {
		return raw, errors.New("invalid uuid")
	}
	copy(raw[:], b)
	return raw, nil
}

// DialVLESS opens a stream to target through the VLESS inbound at server as
// the given user, bound to local, and writes firstPayload as the stream's
// first bytes. It returns without reading the response: Xray sends the
// response header together with the first bytes coming back from the target,
// so it only arrives once the exchange has started. ReadVLESSHeader then
// consumes it. The connection is owned by the caller.
func DialVLESS(server string, uuid string, local string, target string, firstPayload []byte) (net.Conn, error) {
	id, err := parseUUID(uuid)
	if err != nil {
		return nil, err
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host).To4()
	if ip == nil {
		return nil, fmt.Errorf("vless test client only dials ipv4 targets, got %q", host)
	}

	dialer := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}}
	conn, err := dialer.Dial("tcp", server)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	// A fresh key is not needed for plain VLESS; the version byte is 0 and the
	// addons block is empty.
	req := make([]byte, 0, 64)
	req = append(req, vlessVersion)
	req = append(req, id[:]...)
	req = append(req, 0) // no addons
	req = append(req, 1) // command: TCP
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(port))
	req = append(req, p[:]...)
	req = append(req, 1) // address type: IPv4
	req = append(req, ip...)
	req = append(req, firstPayload...)
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// ReadVLESSHeader consumes the VLESS response header: version, addons
// length, addons. It blocks until the server sends its first byte back.
func ReadVLESSHeader(conn net.Conn) error {
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return fmt.Errorf("vless response header: %w", err)
	}
	if head[1] > 0 {
		if _, err := io.ReadFull(conn, make([]byte, head[1])); err != nil {
			return fmt.Errorf("vless response addons: %w", err)
		}
	}
	return nil
}

// randomUUID returns a dashed random UUID, for tests that need fresh users.
func randomUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
