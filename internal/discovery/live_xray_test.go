package discovery

import (
	"context"
	"net"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/PdYrust/RayLimit/internal/xraytest"
)

// The tests in this file run against a real Xray-core process. They lock the
// wire behaviour the stubbed runner tests only assume: what the stats API
// returns for a live user, and what session evidence RayLimit derives from it.

// liveXray starts a real runtime with one account and returns it together
// with that account. Tests skip when no xray binary is available.
func liveXray(t *testing.T) (*xraytest.Runtime, xraytest.Account) {
	t.Helper()

	account := xraytest.Account{User: "alice", Pass: "pw-a"}
	return xraytest.Start(t, xraytest.Options{StatsUserOnline: true, Accounts: []xraytest.Account{account}}), account
}

// queryLiveSessions runs RayLimit's real session query, unmodified, against
// the running runtime: the real `xray api` CLI, real sockets, real output.
func queryLiveSessions(t *testing.T, runtime *xraytest.Runtime) ([]SessionEvidence, error) {
	t.Helper()

	endpoint := APIEndpoint{Name: "api", Network: EndpointNetworkTCP, Address: "127.0.0.1", Port: mustPort(t, runtime.APIAddr)}
	return queryXraySessions(
		context.Background(),
		SessionRuntime{Source: DiscoverySourceHostProcess, Name: "live", Provider: "host"},
		endpoint,
		runtime.APIAddr,
		func(ctx context.Context, command string, args ...string) ([]byte, error) {
			return defaultXrayAPICommandRunner(ctx, runtime.Binary, runtime.APIAddr, 0, command, args...)
		},
		nil,
	)
}

func TestLiveXrayOnlineUserYieldsSessionEvidenceWithClientIP(t *testing.T) {
	runtime, account := liveXray(t)

	runtime.Connect(t, account, "127.0.0.2")
	runtime.WaitOnline(t, account.User)

	evidence, err := queryLiveSessions(t, runtime)
	if err != nil {
		t.Fatalf("session query against live xray: %v", err)
	}
	if len(evidence) != 1 {
		t.Fatalf("expected one session for the live user, got %d: %+v", len(evidence), evidence)
	}
	session := evidence[0].Session
	if session.Client.IP != "127.0.0.2" {
		t.Fatalf("expected client IP 127.0.0.2, got %q", session.Client.IP)
	}
	if want := xrayOnlineIPSessionID(account.User, "127.0.0.2"); session.ID != want {
		t.Fatalf("session ID = %q, want %q", session.ID, want)
	}
}

func TestLiveXrayNoOnlineUsersYieldsNoSessions(t *testing.T) {
	runtime, _ := liveXray(t)

	evidence, err := queryLiveSessions(t, runtime)
	if err != nil {
		t.Fatalf("session query with nobody online: %v", err)
	}
	if len(evidence) != 0 {
		t.Fatalf("expected no sessions with nobody online, got %+v", evidence)
	}
}

func TestLiveXraySessionDisappearsAfterClientDisconnects(t *testing.T) {
	runtime, account := liveXray(t)

	client := runtime.Connect(t, account, "127.0.0.2")
	runtime.WaitOnline(t, account.User)
	client.Close()
	<-client.Closed

	deadline := time.Now().Add(3 * time.Second)
	for {
		evidence, err := queryLiveSessions(t, runtime)
		if err != nil {
			t.Fatalf("session query after disconnect: %v", err)
		}
		if len(evidence) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("session still reported after the client disconnected: %+v", evidence)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestLiveXrayMultipleClientsOfOneUserYieldOneSessionPerIP(t *testing.T) {
	runtime, account := liveXray(t)

	runtime.Connect(t, account, "127.0.0.2")
	runtime.Connect(t, account, "127.0.0.3")
	runtime.WaitOnline(t, account.User)

	evidence, err := queryLiveSessions(t, runtime)
	if err != nil {
		t.Fatalf("session query: %v", err)
	}
	ips := make([]string, 0, len(evidence))
	for _, item := range evidence {
		ips = append(ips, item.Session.Client.IP)
	}
	slices.Sort(ips)
	if !slices.Equal(ips, []string{"127.0.0.2", "127.0.0.3"}) {
		t.Fatalf("client IPs = %q, want both loopback sources", ips)
	}
}

func mustPort(t *testing.T, hostPort string) int {
	t.Helper()

	_, portText, err := net.SplitHostPort(hostPort)
	if err != nil {
		t.Fatalf("split %q: %v", hostPort, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		t.Fatalf("port %q: %v", portText, err)
	}
	return port
}

// After a client disconnects, Xray does not drop everything at once. Measured
// against a real Xray 26.12.22, the dominant state right after a hang-up is
// "no longer listed, but the online map still exists with no IPs" (it was
// observed ~60% of all samples); a rarer intermediate state is "still listed,
// empty IPs". The session query must treat both as "this user is offline"
// and keep reporting every other user.
func TestQueryXraySessionsTreatsDepartedUserAsOffline(t *testing.T) {
	endpoint := APIEndpoint{Name: "api", Network: EndpointNetworkTCP, Address: "127.0.0.1", Port: 10085}
	const bobLive = `{"name":"user>>>bob>>>online","ips":{"203.0.113.20":1}}`

	cases := map[string]struct {
		users   string
		ipsFor  func(user string) ([]byte, error)
		wantIPs []string
	}{
		"dominant: alice gone from the list, her map lingers empty": {
			users: `{"users":["user>>>bob>>>online"]}`,
			ipsFor: func(user string) ([]byte, error) {
				if user == "alice" {
					return []byte(`{"name":"user>>>alice>>>online"}`), nil
				}
				return []byte(bobLive), nil
			},
			wantIPs: []string{"203.0.113.20"},
		},
		"rare: alice still listed but her IPs are already empty": {
			users: `{"users":["user>>>alice>>>online","user>>>bob>>>online"]}`,
			ipsFor: func(user string) ([]byte, error) {
				if user == "alice" {
					return []byte(`{"name":"user>>>alice>>>online","ips":{}}`), nil
				}
				return []byte(bobLive), nil
			},
			wantIPs: []string{"203.0.113.20"},
		},
		"rpc not found for one user": {
			users: `{"users":["user>>>alice>>>online","user>>>bob>>>online"]}`,
			ipsFor: func(user string) ([]byte, error) {
				if user == "alice" {
					return nil, newXraySessionQueryError(SessionEvidenceIssueUnavailable,
						`Xray API command "statsonlineiplist" failed against 127.0.0.1:10085: failed to get stats: rpc error: code = NotFound desc = user>>>alice>>>online not found.`)
				}
				return []byte(bobLive), nil
			},
			wantIPs: []string{"203.0.113.20"},
		},
		"every listed user is empty: nobody is concretely online": {
			users: `{"users":["user>>>alice>>>online"]}`,
			ipsFor: func(string) ([]byte, error) {
				return []byte(`{"name":"user>>>alice>>>online","ips":{}}`), nil
			},
			wantIPs: nil,
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			// These cases are about a user leaving between the two per-user
			// calls, so the runtime is modelled without -all and that path runs.
			evidence, err := queryXraySessions(context.Background(), testXrayEvidenceRuntime(), endpoint, "127.0.0.1:10085",
				func(_ context.Context, command string, args ...string) ([]byte, error) {
					if command == "statsonlineiplist" && len(args) == 1 && args[0] == "-all" {
						return nil, errNoAllFlag()
					}
					if command == "statsgetallonlineusers" {
						return []byte(tc.users), nil
					}
					return tc.ipsFor(args[1])
				}, nil)
			if err != nil {
				t.Fatalf("a departing user must not fail the observation, got %v", err)
			}
			got := make([]string, 0, len(evidence))
			for _, item := range evidence {
				got = append(got, item.Session.Client.IP)
			}
			if !slices.Equal(got, tc.wantIPs) {
				t.Fatalf("client IPs = %q, want %q", got, tc.wantIPs)
			}
		})
	}
}

// A real API failure for one user is not "the user left" and must still fail.
func TestQueryXraySessionsKeepsFailingOnRealAPIErrors(t *testing.T) {
	endpoint := APIEndpoint{Name: "api", Network: EndpointNetworkTCP, Address: "127.0.0.1", Port: 10085}

	_, err := queryXraySessions(context.Background(), testXrayEvidenceRuntime(), endpoint, "127.0.0.1:10085",
		func(_ context.Context, command string, _ ...string) ([]byte, error) {
			if command == "statsgetallonlineusers" {
				return []byte(`{"users":["user>>>alice>>>online"]}`), nil
			}
			return nil, newXraySessionQueryError(SessionEvidenceIssueUnavailable,
				`Xray API command "statsonlineiplist" failed against 127.0.0.1:10085: dial tcp 127.0.0.1:10085: connect: connection refused`)
		}, nil)
	if err == nil {
		t.Fatal("expected an unreachable API to fail the query")
	}
	if code, _ := sessionQueryErrorCode(err); code != SessionEvidenceIssueUnavailable {
		t.Fatalf("expected unavailable, got %q: %v", code, err)
	}
}

// The limiter identity follows the executable, not the PID. Two processes
// started from the same binary therefore share an identity per IP; that is a
// documented limit of the model, and this test pins it so it cannot change
// unnoticed.
func TestSessionRuntimeFromTargetKeysHostRuntimeOnExecutable(t *testing.T) {
	target := RuntimeTarget{
		Source:      DiscoverySourceHostProcess,
		Identity:    RuntimeIdentity{Name: "xray", Binary: "xray"},
		HostProcess: &HostProcessCandidate{PID: 1001, ExecutablePath: "/usr/local/bin/xray"},
	}

	runtime, err := SessionRuntimeFromTarget(target)
	if err != nil {
		t.Fatalf("runtime from target: %v", err)
	}
	if runtime.Instance != "/usr/local/bin/xray" || runtime.StableKey() != "/usr/local/bin/xray" {
		t.Fatalf("expected the executable path to be the stable key, got instance %q key %q", runtime.Instance, runtime.StableKey())
	}

	restarted := target
	restarted.HostProcess.PID = 4242
	afterRestart, err := SessionRuntimeFromTarget(restarted)
	if err != nil {
		t.Fatalf("runtime from restarted target: %v", err)
	}
	if afterRestart.StableKey() != runtime.StableKey() {
		t.Fatalf("stable key changed across a restart: %q -> %q", runtime.StableKey(), afterRestart.StableKey())
	}
	if afterRestart.LegacyStableKey() == runtime.LegacyStableKey() {
		t.Fatal("legacy key must follow the pid")
	}

	container := RuntimeTarget{
		Source:          DiscoverySourceDockerContainer,
		Identity:        RuntimeIdentity{Name: "xray", Binary: "xray"},
		DockerContainer: &DockerContainerCandidate{ID: "c3e116f30e9b"},
	}
	containerRuntime, err := SessionRuntimeFromTarget(container)
	if err != nil {
		t.Fatalf("runtime from container: %v", err)
	}
	if containerRuntime.StableKey() != "c3e116f30e9b" {
		t.Fatalf("expected the container id to be the stable key, got %q", containerRuntime.StableKey())
	}
}

// A runtime with no known executable falls back to the PID rather than
// colliding every keyless runtime into one identity.
func TestSessionRuntimeStableKeyFallsBackToPID(t *testing.T) {
	runtime := SessionRuntime{Source: DiscoverySourceHostProcess, Name: "xray", HostPID: 77}
	if runtime.StableKey() != "pid:77" {
		t.Fatalf("expected the pid fallback, got %q", runtime.StableKey())
	}
}

// Observation must take a bounded number of xray processes no matter how many
// users are online. It used to spawn one `xray api` process per online user,
// which made a per_ip query take half a second at 60 users and seconds at
// hundreds. This counts real API invocations on a real Xray and checks the
// count does not depend on the user count.
func TestLiveObservationCostDoesNotGrowWithOnlineUsers(t *testing.T) {
	runner := &countingAPIRunner{}
	observationCalls := func(n int) int {
		accounts := make([]xraytest.Account, 0, n)
		for i := 0; i < n; i++ {
			accounts = append(accounts, xraytest.Account{User: "user" + strconv.Itoa(i), Pass: "pw"})
		}
		runtime := xraytest.Start(t, xraytest.Options{StatsUserOnline: true, Accounts: accounts})
		defer runtime.Close()
		for i, a := range accounts {
			runtime.Connect(t, a, "127.0.0."+strconv.Itoa(2+i))
		}
		for _, a := range accounts {
			runtime.WaitOnline(t, a.User)
		}
		_, portText, _ := net.SplitHostPort(runtime.APIAddr)
		port, _ := strconv.Atoi(portText)
		endpoint := APIEndpoint{Name: "api", Network: EndpointNetworkTCP, Address: "127.0.0.1", Port: port}

		runner.bind(runtime.Binary, runtime.APIAddr)
		evidence, err := queryXraySessions(context.Background(), SessionRuntime{Source: DiscoverySourceHostProcess}, endpoint, runtime.APIAddr, runner.run, nil)
		if err != nil {
			t.Fatalf("observe with %d users: %v", n, err)
		}
		if len(evidence) != n {
			t.Fatalf("expected %d sessions, got %d", n, len(evidence))
		}
		return runner.count()
	}

	small, large := observationCalls(2), observationCalls(20)
	t.Logf("API processes: %d online users -> %d calls; %d online users -> %d calls", 2, small, 20, large)
	if large != small {
		t.Fatalf("observation cost grows with the user count again (N+1 is back): %d users -> %d calls, %d users -> %d calls", 2, small, 20, large)
	}
	if small > 2 {
		t.Fatalf("observation should need at most two API processes, used %d", small)
	}
}

// countingAPIRunner runs the real xray binary and counts how often it ran.
type countingAPIRunner struct {
	binary string
	server string
	n      int
}

func (r *countingAPIRunner) bind(binary string, server string) {
	r.binary, r.server, r.n = binary, server, 0
}

func (r *countingAPIRunner) count() int { return r.n }

func (r *countingAPIRunner) run(ctx context.Context, command string, args ...string) ([]byte, error) {
	r.n++
	return defaultXrayAPICommandRunner(ctx, r.binary, r.server, 0, command, args...)
}
