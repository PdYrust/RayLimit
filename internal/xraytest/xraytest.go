// Package xraytest runs a real Xray-core process on loopback so tests can
// exercise the parts of RayLimit that talk to a live runtime.
//
// Every address is 127.0.0.1 with a port the kernel picks, so nothing here
// needs a public or external port. Xray itself refuses to record a client
// whose source address is exactly 127.0.0.1 as online, so the bundled SOCKS5
// client binds to 127.0.0.2 instead.
package xraytest

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// BinaryEnv names the environment variable that points tests at a real
// xray executable. Tests skip when neither it nor PATH provides one.
const BinaryEnv = "RAYLIMIT_TEST_XRAY_BINARY"

// binaryResult memoizes one binary lookup per process so a missing binary
// costs a single LookPath instead of one per test.
type binaryResult struct {
	path string
	ok   bool
}

var (
	binaryOnce   sync.Once
	binaryCached binaryResult
)

func lookupBinary() binaryResult {
	binaryOnce.Do(func() {
		binaryCached = binaryResult{path: resolveBinary()}
		binaryCached.ok = binaryCached.path != ""
	})
	return binaryCached
}

func resolveBinary() string {
	if env := os.Getenv(BinaryEnv); env != "" {
		path := filepath.Clean(env)
		info, err := os.Stat(path)
		if err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return path
		}
		return ""
	}
	path, err := exec.LookPath("xray")
	if err != nil {
		return ""
	}
	return path
}

// LookupBinary returns the real xray executable tests should use, or skips
// the test when none is available so CI without Xray stays green.
func LookupBinary(t *testing.T) string {
	t.Helper()

	result := lookupBinary()
	path, ok := result.path, result.ok
	if !ok {
		t.Skipf("no real xray binary: set %s or put xray on PATH", BinaryEnv)
	}
	return path
}

// BulkBytes is the size of the fixed bulk transfer the origin serves on
// /download and accepts on /upload. 16 MiB is large enough to yield a stable
// throughput on loopback and small enough to finish in well under a second
// when unshaped.
const BulkBytes = 16 << 20

// Account is one SOCKS user. Xray derives the online-user name from the
// "user" field for the socks protocol, so Name is what the stats API reports.
type Account struct {
	User string
	Pass string
}

// Runtime is a real, running Xray-core process.
type Runtime struct {
	Binary    string
	Dir       string
	Config    string
	PID       int
	APIAddr   string // host:port of the gRPC API inbound
	SocksAddr string // host:port of the SOCKS inbound
	// SocksAddrB is the second SOCKS inbound's address, when configured.
	SocksAddrB string
	Origin     *httptestOrigin

	// vlessAddr is the tag -> listening address of every VLESS inbound.
	vlessAddr map[string]string

	cmd    *exec.Cmd
	logs   *syncBuffer
	done   chan error
	cancel context.CancelFunc
	mu     sync.Mutex
}

// Options configures Start.
type Options struct {
	// StatsUserOnline enables per-user online IP tracking in the Xray
	// policy. Without it Xray never records online users.
	StatsUserOnline bool
	// Services overrides api.services. The default registers StatsService,
	// which is what backs the online-user commands.
	Services []string
	// LogLevel sets Xray's loglevel and makes Xray's stderr available through
	// Logs. Empty means "warning" with stderr discarded.
	LogLevel string
	// SocketMark, when non-zero, sets streamSettings.sockopt.mark on the
	// freedom outbound, so every packet Xray sends carries that mark.
	SocketMark int
	// BufferSizeKiB sets policy.levels.0.bufferSize in KiB: Xray's own
	// per-connection buffer. Zero leaves Xray's default (512 KiB on amd64,
	// 4 KiB on arm64, 0 on arm).
	BufferSizeKiB int
	// Accounts lists the SOCKS users to configure.
	Accounts []Account
	// SecondInbound adds a second SOCKS inbound with the given tag and
	// accounts, on its own port, so tests can give two inbounds different
	// limits. Its address is exposed as SocksAddrB.
	SecondInbound *SecondInboundOptions
	// Sockopt sets streamSettings.sockopt for the main SOCKS inbound, as raw
	// JSON. The second inbound has its own, in SecondInboundOptions. The two
	// are independent, which is what lets one Xray give each inbound its own
	// TCP buffer. It replaces any SocketMark stream settings on that inbound.
	Sockopt json.RawMessage
	// OutboundSockopt sets streamSettings.sockopt on the freedom outbound, as
	// raw JSON. Upload leaves Xray on that socket, so a queued-data cap for
	// upload has to sit here; one on the inbound does not reach it.
	OutboundSockopt json.RawMessage
	// vlessInbounds is set by StartVLESS and adds VLESS inbounds to the
	// server config. It is unexported because a caller should use StartVLESS.
	vlessInbounds []VLESSInbound
}

// SecondInboundOptions describes the optional second SOCKS inbound.
type SecondInboundOptions struct {
	Tag      string
	Accounts []Account
	// Sockopt sets streamSettings.sockopt for this inbound, as raw JSON.
	Sockopt json.RawMessage
}

// Start launches a real Xray-core with a loopback-only API inbound, a
// password-authenticated SOCKS inbound, and a local HTTP origin behind it.
func Start(t *testing.T, opts Options) *Runtime {
	t.Helper()

	binary := LookupBinary(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")

	apiPort := freePort(t)
	socksPort := freePort(t)
	origin := startOrigin(t)
	logLevel := opts.LogLevel
	if logLevel == "" {
		logLevel = "warning"
	}

	services := opts.Services
	if len(services) == 0 {
		services = []string{"StatsService", "HandlerService"}
	}
	accounts := opts.Accounts
	if len(accounts) == 0 {
		accounts = []Account{{User: "alice", Pass: "pw-a"}}
	}
	level := map[string]any{
		"statsUserUplink":   true,
		"statsUserDownlink": true,
	}
	if opts.StatsUserOnline {
		level["statsUserOnline"] = true
	}
	if opts.BufferSizeKiB != 0 {
		level["bufferSize"] = opts.BufferSizeKiB
	}
	sockopt := map[string]any{}
	if opts.SocketMark != 0 {
		sockopt["mark"] = opts.SocketMark
	}
	stream := map[string]any{}
	if len(sockopt) != 0 {
		stream["sockopt"] = sockopt
	}
	// freedom blocks loopback/private targets by default. The origin lives
	// on loopback, so allow it explicitly; the first matching rule wins.
	direct := map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{
		"firewall": []any{map[string]any{"action": "allow", "ip": []string{"127.0.0.1"}}},
	}}
	if len(stream) != 0 {
		direct["streamSettings"] = stream
	}
	if len(opts.OutboundSockopt) != 0 {
		direct["streamSettings"] = map[string]any{"sockopt": opts.OutboundSockopt}
	}
	socksInbound := map[string]any{
		"tag":      "socks-in",
		"listen":   "127.0.0.1",
		"port":     socksPort,
		"protocol": "socks",
		"settings": map[string]any{
			"auth": "password",
			"accounts": mapAccounts(accounts, func(a Account) map[string]any {
				return map[string]any{"user": a.User, "pass": a.Pass}
			}),
		},
	}
	if len(stream) != 0 {
		socksInbound["streamSettings"] = stream
	}
	if len(opts.Sockopt) != 0 {
		socksInbound["streamSettings"] = map[string]any{"sockopt": opts.Sockopt}
	}
	// The inbound list starts with the API inbound and the first SOCKS
	// inbound, and grows by a second SOCKS inbound when one is requested.
	inbounds := []any{map[string]any{
		"tag":      "api",
		"listen":   "127.0.0.1",
		"port":     apiPort,
		"protocol": "dokodemo-door",
		"settings": map[string]any{"address": "127.0.0.1"},
	}, socksInbound}
	socksPortB := 0
	if opts.SecondInbound != nil {
		socksPortB = freePort(t)
		second := map[string]any{
			"tag":      opts.SecondInbound.Tag,
			"listen":   "127.0.0.1",
			"port":     socksPortB,
			"protocol": "socks",
			"settings": map[string]any{
				"auth": "password",
				"accounts": mapAccounts(opts.SecondInbound.Accounts, func(a Account) map[string]any {
					return map[string]any{"user": a.User, "pass": a.Pass}
				}),
			},
		}
		if len(stream) != 0 {
			second["streamSettings"] = stream
		}
		if len(opts.SecondInbound.Sockopt) != 0 {
			second["streamSettings"] = map[string]any{"sockopt": opts.SecondInbound.Sockopt}
		}
		inbounds = append(inbounds, second)
	}
	vlessAddr := map[string]string{}
	for _, in := range opts.vlessInbounds {
		port := freePort(t)
		clients := make([]any, 0, len(in.Users))
		for _, u := range in.Users {
			clients = append(clients, map[string]any{"id": u.UUID, "email": u.Email})
		}
		inbounds = append(inbounds, map[string]any{
			"tag":      in.Tag,
			"listen":   "127.0.0.1",
			"port":     port,
			"protocol": "vless",
			"settings": map[string]any{"clients": clients, "decryption": "none"},
		})
		vlessAddr[in.Tag] = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	}
	outbounds := []any{direct, map[string]any{"tag": "api", "protocol": "freedom"}}

	config := map[string]any{
		"log":   map[string]any{"loglevel": logLevel},
		"api":   map[string]any{"tag": "api", "services": services},
		"stats": map[string]any{},
		"policy": map[string]any{
			"levels": map[string]any{"0": level},
			// Per-outbound counters let a test read how many bytes Xray itself
			// pulled from the origin: the number the provider bills.
			"system": map[string]any{"statsOutboundUplink": true, "statsOutboundDownlink": true},
		},
		// Without this rule the API inbound falls through to the freedom
		// outbound and proxies back into itself in a tight loop.
		"routing": map[string]any{"rules": []any{
			map[string]any{"type": "field", "inboundTag": []string{"api"}, "outboundTag": "api"},
		}},
		"inbounds":  inbounds,
		"outbounds": outbounds,
	}
	body, err := json.Marshal(config)
	if err != nil {
		t.Fatalf("marshal xray config: %v", err)
	}
	if err := os.WriteFile(configPath, body, 0o600); err != nil {
		t.Fatalf("write xray config: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	logs := &syncBuffer{}
	cmd := exec.CommandContext(ctx, binary, "run", "-c", configPath)
	cmd.Dir = dir
	cmd.Stdout = logs
	cmd.Stderr = logs
	setParentDeathSignal(cmd)
	if err := cmd.Start(); err != nil {
		cancel()
		origin.Close()
		t.Fatalf("start xray %s: %v", binary, err)
	}

	runtime := &Runtime{
		Binary:    binary,
		Dir:       dir,
		Config:    configPath,
		PID:       cmd.Process.Pid,
		APIAddr:   net.JoinHostPort("127.0.0.1", strconv.Itoa(apiPort)),
		SocksAddr: net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort)),
		Origin:    origin,
		vlessAddr: vlessAddr,
		SocksAddrB: func() string {
			if socksPortB == 0 {
				return ""
			}
			return net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPortB))
		}(),
		cmd:    cmd,
		logs:   logs,
		done:   make(chan error, 1),
		cancel: cancel,
	}
	go func() { runtime.done <- cmd.Wait() }()
	t.Cleanup(runtime.Close)

	// Xray opens its listeners one at a time, so the API being up says
	// nothing about the SOCKS inbound. Wait for every listener the runtime
	// exposes; under a full parallel test run the SOCKS one can otherwise
	// still be closed when the first client dials.
	listeners := []string{runtime.APIAddr, runtime.SocksAddr}
	if runtime.SocksAddrB != "" {
		listeners = append(listeners, runtime.SocksAddrB)
	}
	for _, tag := range sortedVLESSKeys(vlessAddr) {
		listeners = append(listeners, vlessAddr[tag])
	}
	for _, addr := range listeners {
		if err := waitReachable(addr, 10*time.Second); err != nil {
			t.Fatalf("xray did not start listening on %s: %v\nstderr:\n%s", addr, err, runtime.stderr())
		}
	}
	return runtime
}

// sortedVLESSKeys returns the tags in a stable order, so the listeners are
// waited for deterministically.
func sortedVLESSKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// Restart stops the Xray process and starts a new one from the same config
// directory and binary, the way a service manager restarts it: same executable,
// same arguments, new PID. Ports are reused because the old process has
// released them. It returns the runtime, whose PID and APIAddr are updated.
func (r *Runtime) Restart(t *testing.T) *Runtime {
	t.Helper()

	r.stopProcess()

	logs := &syncBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, r.Binary, "run", "-c", r.Config)
	cmd.Dir = r.Dir
	cmd.Stdout = logs
	cmd.Stderr = logs
	setParentDeathSignal(cmd)
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("restart xray %s: %v", r.Binary, err)
	}

	r.mu.Lock()
	r.PID = cmd.Process.Pid
	r.cmd = cmd
	r.logs = logs
	r.done = make(chan error, 1)
	r.cancel = cancel
	r.mu.Unlock()
	go func() { r.done <- cmd.Wait() }()

	// The old process has released its sockets by now, but a new listener
	// on the same port can still race the kernel's cleanup; a short pause
	// keeps the restart deterministic.
	time.Sleep(200 * time.Millisecond)
	// Xray opens its listeners one at a time, so the API being up says
	// nothing about the SOCKS inbound. Wait for both.
	for _, addr := range []string{r.APIAddr, r.SocksAddr} {
		if err := waitReachable(addr, 10*time.Second); err != nil {
			t.Fatalf("restarted xray did not start listening on %s: %v", addr, err)
		}
	}
	return r
}

// Close stops the process, waits for it to exit, and shuts the origin down.
// It is idempotent.
func (r *Runtime) Close() {
	r.stopProcess()
	r.Origin.Close()
}

// stopProcess stops only the Xray process and leaves the origin running.
// Restart relies on that: the new process connects to the same origin.
func (r *Runtime) stopProcess() {
	r.mu.Lock()
	if r.cancel == nil {
		r.mu.Unlock()
		return
	}
	r.cancel()
	r.cancel = nil
	r.mu.Unlock()

	select {
	case <-r.done:
	case <-time.After(10 * time.Second):
		_ = r.cmd.Process.Kill()
		<-r.done
	}
}

// stderr returns what Xray has written to stderr since it last started.
func (r *Runtime) stderr() string {
	if buf, ok := r.cmd.Stderr.(*syncBuffer); ok {
		return buf.String()
	}
	return ""
}

// Logs returns everything Xray has written to stdout and stderr since it last
// started. Xray writes its access log to stdout, so this is where accepted
// and failed proxy connections show up.
func (r *Runtime) Logs() string {
	if r.logs == nil {
		return ""
	}
	return r.logs.String()
}

// API runs one `xray api` command against the running process and returns
// stdout, or the combined error output when the command fails.
func (r *Runtime) API(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	full := append([]string{"api"}, args...)
	full = append(full, "--server="+r.APIAddr)
	cmd := exec.CommandContext(ctx, r.Binary, full...)
	stdout, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			// "failed to dial" from the xray CLI means the API was not
			// there when the command ran. Say whether the process is still
			// alive, and what it last printed, so a death during a test is
			// reported as that and not as a flaky query.
			detail := strings.TrimSpace(string(exit.Stderr))
			if strings.Contains(detail, "failed to dial") {
				select {
				case werr := <-r.done:
					if werr == nil {
						werr = errXrayExited
					}
					r.done <- werr
					return "", fmt.Errorf("xray %s: the runtime exited before the query (%v); its last output:\n%s", joinArgs(full), werr, strings.TrimSpace(r.stderr()))
				default:
				}
			}
			return "", fmt.Errorf("xray %s: %w: %s", joinArgs(full), err, detail)
		}
		return "", fmt.Errorf("xray %s: %w", joinArgs(full), err)
	}
	return string(stdout), nil
}

var errXrayExited = errors.New("xray exited")

// Client is a live proxied stream through the SOCKS inbound. Xray reports
// its source address as an online IP for the account while it stays open.
type Client struct {
	conn   net.Conn
	closed chan struct{}
	// Closed is released once the proxied stream has ended.
	Closed <-chan struct{}
}

// Connect opens a SOCKS5 stream for account, bound to local so the source
// address Xray sees is not the 127.0.0.1 it ignores. The stream stays open,
// with the origin trickling a response body, until Close is called.
// ConnectVia is Connect through a specific SOCKS inbound of this runtime,
// so a test can drive the second inbound.
func (r *Runtime) ConnectVia(t *testing.T, account Account, local string, socksAddr string) *Client {
	t.Helper()

	conn := r.dialSocksAt(t, account, local, socksAddr)
	closed := make(chan struct{})
	client := &Client{conn: conn, closed: closed, Closed: closed}
	t.Cleanup(client.Close)

	if _, err := conn.Write([]byte("GET /stream HTTP/1.0\r\nHost: origin\r\n\r\n")); err != nil {
		t.Fatalf("socks5 request: %v", err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		t.Fatalf("clear deadline: %v", err)
	}

	go func() {
		_, _ = io.Copy(io.Discard, conn)
		close(closed)
	}()
	return client
}

func (r *Runtime) Connect(t *testing.T, account Account, local string) *Client {
	t.Helper()

	conn := r.dialSocks(t, account, local)
	closed := make(chan struct{})
	client := &Client{conn: conn, closed: closed, Closed: closed}
	t.Cleanup(client.Close)

	if _, err := conn.Write([]byte("GET /stream HTTP/1.0\r\nHost: origin\r\n\r\n")); err != nil {
		t.Fatalf("socks5 request: %v", err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		t.Fatalf("clear deadline: %v", err)
	}

	// Drain the response in the background so the stream stays open and the
	// kernel buffers never block the origin.
	go func() {
		_, _ = io.Copy(io.Discard, conn)
		close(closed)
	}()
	return client
}

// Close terminates the stream. It is idempotent.
func (c *Client) Close() {
	if c == nil {
		return
	}
	_ = c.conn.Close()
}

// WaitOnline blocks until Xray reports at least one online IP for user,
// which proves the proxied stream was registered rather than assumed.
func (r *Runtime) WaitOnline(t *testing.T, user string) []string {
	t.Helper()

	deadline := time.Now().Add(10 * time.Second)
	for {
		ips, err := r.OnlineIPs(user)
		if err == nil && len(ips) > 0 {
			return ips
		}
		if time.Now().After(deadline) {
			online, _ := r.API("statsgetallonlineusers")
			t.Fatalf("xray never reported %q online (last error: %v); online users now: %s", user, err, strings.TrimSpace(online))
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// OnlineIPs returns the client IPs Xray currently reports for user.
func (r *Runtime) OnlineIPs(user string) ([]string, error) {
	out, err := r.API("statsonlineiplist", "-email", user)
	if err != nil {
		return nil, err
	}
	var response struct {
		IPs map[string]int64 `json:"ips"`
	}
	if err := json.Unmarshal([]byte(out), &response); err != nil {
		return nil, fmt.Errorf("decode statsonlineiplist for %q: %w", user, err)
	}
	ips := make([]string, 0, len(response.IPs))
	for ip := range response.IPs {
		ips = append(ips, ip)
	}
	return ips, nil
}

// OnlineUsers returns the raw user records from statsgetallonlineusers.
func (r *Runtime) OnlineUsers() ([]string, error) {
	out, err := r.API("statsgetallonlineusers")
	if err != nil {
		return nil, err
	}
	var response struct {
		Users []string `json:"users"`
	}
	if err := json.Unmarshal([]byte(out), &response); err != nil {
		return nil, fmt.Errorf("decode statsgetallonlineusers: %w", err)
	}
	return response.Users, nil
}

// httptestOrigin is a loopback HTTP server whose /stream response trickles
// slowly so a proxied connection stays open for as long as a test needs.
type httptestOrigin struct {
	Addr string
	srv  *http.Server
	// served counts body bytes handed to the network stack on /download.
	served atomic.Int64
}

// Served returns how many /download body bytes the origin has produced.
func (o *httptestOrigin) Served() int64 {
	return o.served.Load()
}

func startOrigin(t *testing.T) *httptestOrigin {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for origin: %v", err)
	}
	origin := &httptestOrigin{Addr: listener.Addr().String()}
	origin.srv = &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/download":
				// Endless download: serves until the client hangs up, so a
				// test can measure how much the origin produced versus how
				// much the client actually received.
				w.Header().Set("Content-Length", strconv.Itoa(BulkBytes))
				w.WriteHeader(http.StatusOK)
				chunk := make([]byte, 64*1024)
				for sent := 0; sent < BulkBytes; {
					n := min(len(chunk), BulkBytes-sent)
					if _, err := w.Write(chunk[:n]); err != nil {
						return
					}
					origin.served.Add(int64(n))
					sent += n
				}
				return
			case "/upload":
				// Bulk upload sink: discard the body, report its size.
				n, _ := io.Copy(io.Discard, r.Body)
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, "uploaded="+strconv.FormatInt(n, 10))
				return
			}
			w.WriteHeader(http.StatusOK)
			buf := make([]byte, 32*1024)
			// About 40 seconds at 32 KiB every 300ms; a test ends it early
			// by closing the proxied stream, which cancels this request.
			for i := 0; i < 130; i++ {
				if _, err := w.Write(buf); err != nil {
					return
				}
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				select {
				case <-r.Context().Done():
					return
				case <-time.After(300 * time.Millisecond):
				}
			}
		}),
	}
	go func() { _ = origin.srv.Serve(listener) }()
	return origin
}

func (o *httptestOrigin) Close() {
	if o == nil || o.srv == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = o.srv.Shutdown(ctx)
}

func socks5Handshake(conn net.Conn, account Account, target string) error {
	host, portText, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host).To4()
	if ip == nil {
		return fmt.Errorf("socks5 target %q is not IPv4", host)
	}
	write := func(b []byte) error {
		_, err := conn.Write(b)
		return err
	}
	readExactly := func(n int) ([]byte, error) {
		buf := make([]byte, n)
		_, err := io.ReadFull(conn, buf)
		return buf, err
	}

	if err := write([]byte{0x05, 0x01, 0x02}); err != nil {
		return err
	}
	reply, err := readExactly(2)
	if err != nil {
		return err
	}
	if reply[0] != 0x05 || reply[1] != 0x02 {
		return fmt.Errorf("socks5 method negotiation failed: %x", reply)
	}
	auth := []byte{0x01, byte(len(account.User))}
	auth = append(auth, account.User...)
	auth = append(auth, byte(len(account.Pass)))
	auth = append(auth, account.Pass...)
	if err := write(auth); err != nil {
		return err
	}
	if reply, err = readExactly(2); err != nil {
		return err
	}
	if reply[1] != 0x00 {
		return fmt.Errorf("socks5 auth failed for %q: %x", account.User, reply)
	}

	request := []byte{0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], 0, 0}
	binary.BigEndian.PutUint16(request[8:], uint16(port))
	if err := write(request); err != nil {
		return err
	}
	head, err := readExactly(4)
	if err != nil {
		return err
	}
	if head[1] != 0x00 {
		return fmt.Errorf("socks5 connect failed: rep=%x", head)
	}
	switch head[3] {
	case 0x01:
		_, err = readExactly(6)
	case 0x04:
		_, err = readExactly(18)
	case 0x03:
		length, err := readExactly(1)
		if err != nil {
			return err
		}
		_, err = readExactly(int(length[0]) + 2)
	default:
		return fmt.Errorf("socks5 unsupported address type %x", head[3])
	}
	return err
}

func freePort(t *testing.T) int {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func waitReachable(addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		time.Sleep(25 * time.Millisecond)
	}
	return errors.New("timed out")
}

func mapAccounts(accounts []Account, fn func(Account) map[string]any) []any {
	mapped := make([]any, 0, len(accounts))
	for _, account := range accounts {
		mapped = append(mapped, fn(account))
	}
	return mapped
}

func joinArgs(args []string) string {
	out := ""
	for i, arg := range args {
		if i > 0 {
			out += " "
		}
		out += strconv.Quote(arg)
	}
	return out
}

// syncBuffer is a minimal goroutine-safe writer for collecting stderr.
type syncBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

// dialSocks opens a SOCKS5 stream to the origin for account, bound to local,
// with the handshake completed and no deadline set. The caller owns conn.
func (r *Runtime) dialSocks(t *testing.T, account Account, local string) net.Conn {
	t.Helper()
	return r.dialSocksAt(t, account, local, r.SocksAddr)
}

// dialSocksAt is dialSocks against an explicit SOCKS inbound address.
func (r *Runtime) dialSocksAt(t *testing.T, account Account, local string, socksAddr string) net.Conn {
	t.Helper()

	dialer := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}}
	conn, err := dialer.Dial("tcp", socksAddr)
	if err != nil {
		t.Fatalf("dial socks %s from %s: %v", socksAddr, local, err)
	}
	t.Cleanup(func() { _ = conn.Close() })

	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := socks5Handshake(conn, account, r.Origin.Addr); err != nil {
		t.Fatalf("socks5 handshake: %v", err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		t.Fatalf("clear deadline: %v", err)
	}
	return conn
}

// TransferDirection selects which way a bulk Transfer moves data.
type TransferDirection int

const (
	// Download fetches BulkBytes from the origin through Xray.
	Download TransferDirection = iota
	// Upload pushes BulkBytes to the origin through Xray.
	Upload
)

// Run performs one bulk transfer of BulkBytes for account from local, through
// the SOCKS inbound, and returns how long the exchange took.
func (r *Runtime) Run(t *testing.T, account Account, local string, direction TransferDirection) time.Duration {
	t.Helper()
	return r.RunVia(t, account, local, r.SocksAddr, direction)
}

// RunVia is Run through an explicit SOCKS inbound address, so a test can
// pick which inbound of the runtime a client enters through.
func (r *Runtime) RunVia(t *testing.T, account Account, local string, socksAddr string, direction TransferDirection) time.Duration {
	t.Helper()

	conn := r.dialSocksAt(t, account, local, socksAddr)
	if err := conn.SetDeadline(time.Now().Add(120 * time.Second)); err != nil {
		t.Fatalf("deadline: %v", err)
	}
	start := time.Now()
	if direction == Download {
		request := "GET /download HTTP/1.0\r\nHost: origin\r\n\r\n"
		if _, err := io.WriteString(conn, request); err != nil {
			t.Fatalf("write download request: %v", err)
		}
		n, err := io.Copy(io.Discard, conn)
		if err != nil {
			t.Fatalf("download: %v after %d bytes", err, n)
		}
		// Headers are a few dozen bytes; the body must be complete.
		if n < BulkBytes {
			t.Fatalf("download was short: %d bytes, want at least %d", n, BulkBytes)
		}
	} else {
		request := fmt.Sprintf("POST /upload HTTP/1.0\r\nHost: origin\r\nContent-Length: %d\r\n\r\n", BulkBytes)
		if _, err := io.WriteString(conn, request); err != nil {
			t.Fatalf("write upload request: %v", err)
		}
		chunk := make([]byte, 64*1024)
		for sent := 0; sent < BulkBytes; {
			n := min(len(chunk), BulkBytes-sent)
			if _, err := conn.Write(chunk[:n]); err != nil {
				t.Fatalf("upload after %d bytes: %v", sent, err)
			}
			sent += n
		}
		// HTTP/1.0: the server answers after it has the whole body. Reading
		// the response proves the upload was fully received by the origin.
		response, err := io.ReadAll(conn)
		if err != nil {
			t.Fatalf("read upload response: %v", err)
		}
		if !strings.Contains(string(response), "uploaded="+strconv.Itoa(BulkBytes)) {
			t.Fatalf("origin did not receive the full upload: %q", response)
		}
	}
	elapsed := time.Since(start)
	_ = conn.Close()
	return elapsed
}

// DialRawFor opens a SOCKS5 stream for account from local with the handshake
// completed and nothing else written. It is for diagnostics; tests should
// prefer Run.
func (r *Runtime) DialRawFor(account Account, local string) (net.Conn, error) {
	dialer := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(local)}}
	conn, err := dialer.Dial("tcp", r.SocksAddr)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if err := socks5Handshake(conn, account, r.Origin.Addr); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

// DownloadFor downloads through Xray for at most d, then hangs up, and
// returns how many body bytes the client actually received.
func (r *Runtime) DownloadFor(t *testing.T, account Account, local string, d time.Duration) int64 {
	t.Helper()

	conn := r.dialSocks(t, account, local)
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(d))
	if _, err := io.WriteString(conn, "GET /download HTTP/1.0\r\nHost: origin\r\n\r\n"); err != nil {
		t.Fatalf("write: %v", err)
	}
	n, _ := io.Copy(io.Discard, conn) // a timeout error is the expected end
	return n
}

// PulledFromOrigin returns the bytes Xray's "direct" outbound has read from
// the origin since Xray started (downlink of the direct outbound). This is
// the traffic the server actually pulled from the internet side.
func (r *Runtime) PulledFromOrigin(t *testing.T) int64 {
	t.Helper()

	out, err := r.API("statsquery", "-pattern", "outbound>>>direct>>>traffic>>>downlink")
	if err != nil {
		t.Fatalf("statsquery: %v", err)
	}
	var response struct {
		Stat []struct {
			Name  string `json:"name"`
			Value int64  `json:"value"`
		} `json:"stat"`
	}
	if err := json.Unmarshal([]byte(out), &response); err != nil {
		t.Fatalf("decode statsquery: %v", err)
	}
	for _, stat := range response.Stat {
		if stat.Name == "outbound>>>direct>>>traffic>>>downlink" {
			return stat.Value
		}
	}
	return 0
}
