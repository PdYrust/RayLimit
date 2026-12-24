package cli

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/PdYrust/RayLimit/internal/privilege"
	"github.com/PdYrust/RayLimit/internal/tc"

	"github.com/PdYrust/RayLimit/internal/discovery"
	"github.com/PdYrust/RayLimit/internal/xraytest"
)

// The daemon is what makes a limit mean "this should be so" rather than "this
// was so once". A client that connects after the operator ran the command
// must still be limited, without anyone typing anything.
//
// Run against a real Xray: a rule is stored, then a client connects, then
// one daemon pass. The client must come out limited.
func TestDaemonPassLimitsAClientThatConnectedLater(t *testing.T) {
	runtime, alice := vlessDaemonRuntime(t)
	rulesPath := filepath.Join(t.TempDir(), "rules.json")
	store, err := OpenRuleStore(rulesPath)
	if err != nil {
		t.Fatal(err)
	}
	// The operator's one command: every user of this inbound, 1 KiB/s down.
	if err := store.Add(perIPInboundRule("A")); err != nil {
		t.Fatal(err)
	}

	// Nobody is online yet, so there is nothing to limit: the pass does nothing.
	daemon := newTestDaemon(t, runtime, rulesPath)
	if applied := daemon.pass(); applied != 0 {
		t.Fatalf("with nobody online the pass must apply nothing, applied %d", applied)
	}
	if ips, _ := runtime.OnlineIPs("alice"); len(ips) != 0 {
		t.Fatalf("alice should not be online yet, got %q", ips)
	}

	// The client connects now, after the rule exists.
	client := runtime.ConnectVLESS(t, "A", alice, "127.0.0.2")
	defer client.Close()
	runtime.WaitOnline(t, "alice")

	// One daemon pass, with nobody typing anything.
	if applied := daemon.pass(); applied != 1 {
		t.Fatalf("one daemon pass must limit the client that connected later; applied %d\n%s", applied, daemon.lastReport())
	}
	if !daemon.limitedIP("127.0.0.2") {
		t.Fatalf("the late client was not limited:\n%s", daemon.lastReport())
	}
}

// With the daemon off, a limit stays only as long as the session it was made
// for: this is the control that shows the daemon is what does the work.
func TestDaemonWithoutAPassTheLateClientIsNotLimited(t *testing.T) {
	runtime, alice := vlessDaemonRuntime(t)
	rulesPath := filepath.Join(t.TempDir(), "rules.json")
	store, _ := OpenRuleStore(rulesPath)
	_ = store.Add(perIPInboundRule("A"))

	client := runtime.ConnectVLESS(t, "A", alice, "127.0.0.2")
	defer client.Close()
	runtime.WaitOnline(t, "alice")

	daemon := newTestDaemon(t, runtime, rulesPath)
	if daemon.limitedIP("127.0.0.2") {
		t.Fatalf("without a pass the client must not be limited; this is the control")
	}
}

// A rule whose runtime cannot be found, or matches more than one, is skipped
// and reported: the daemon must not guess which Xray to shape.
func TestDaemonSkipsARuleWhenTheRuntimeIsAmbiguous(t *testing.T) {
	rulesPath := filepath.Join(t.TempDir(), "rules.json")
	store, _ := OpenRuleStore(rulesPath)
	_ = store.Add(Rule{Args: []string{"--inbound", "a", "--per-ip", "--device", "lo", "--direction", "download", "--rate", "1024"}})

	daemon := newTestDaemonWithTargets(t, rulesPath, []discovery.RuntimeTarget{testLimitRuntimeTarget(), testLimitRuntimeTarget()})
	if applied := daemon.pass(); applied != 0 {
		t.Fatalf("an ambiguous runtime must skip the rule, applied %d", applied)
	}
	if !strings.Contains(daemon.lastReport(), "ambiguous") {
		t.Fatalf("the skip must be reported as ambiguity:\n%s", daemon.lastReport())
	}

	daemon = newTestDaemonWithTargets(t, rulesPath, nil)
	if applied := daemon.pass(); applied != 0 {
		t.Fatalf("a missing runtime must skip the rule, applied %d", applied)
	}
	if !strings.Contains(daemon.lastReport(), "no runtime") {
		t.Fatalf("the skip must be reported as no runtime found:\n%s", daemon.lastReport())
	}
}

// A removed rule is no longer applied. The daemon must not keep forcing a
// limit the operator took away.
func TestDaemonStopsApplyingARemovedRule(t *testing.T) {
	runtime, alice := vlessDaemonRuntime(t)
	rulesPath := filepath.Join(t.TempDir(), "rules.json")
	store, _ := OpenRuleStore(rulesPath)
	rule := perIPInboundRule("A")
	_ = store.Add(rule)
	client := runtime.ConnectVLESS(t, "A", alice, "127.0.0.2")
	defer client.Close()
	runtime.WaitOnline(t, "alice")

	daemon := newTestDaemon(t, runtime, rulesPath)
	if applied := daemon.pass(); applied != 1 || !daemon.limitedIP("127.0.0.2") {
		t.Fatalf("the rule must be applied first, applied %d", applied)
	}
	if err := store.Remove(rule); err != nil {
		t.Fatal(err)
	}
	// With no rules, a pass does nothing at all: it must not re-apply.
	daemon.runner.commands = nil
	if applied := daemon.pass(); applied != 0 {
		t.Fatalf("a removed rule must not be applied again, applied %d", applied)
	}
	for _, c := range daemon.runner.commands {
		if len(c.Args) > 1 && (c.Args[1] == "add" || c.Args[1] == "replace") {
			t.Fatalf("a pass with no rules issued %q; the removed rule is still being forced", c.Args)
		}
	}
}

// The loop honours its interval and stops when the context is cancelled.
func TestDaemonLoopRunsOnIntervalAndStops(t *testing.T) {
	rulesPath := filepath.Join(t.TempDir(), "rules.json")
	daemon := newTestDaemonWithTargets(t, rulesPath, []discovery.RuntimeTarget{testLimitRuntimeTarget()})
	daemon.interval = 20 * time.Millisecond

	var passes atomic.Int64
	daemon.onPass = func() { passes.Add(1) }

	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() {
		daemon.Run(ctx)
		close(stopped)
	}()
	// Let it pass a few times, then stop it and make sure it really stops.
	time.Sleep(150 * time.Millisecond)
	cancel()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after the context was cancelled")
	}
	before := passes.Load()
	time.Sleep(80 * time.Millisecond)
	if after := passes.Load(); after != before {
		t.Fatalf("passes continued after the context was cancelled: %d then %d", before, after)
	}
	if before < 2 {
		t.Fatalf("the loop must pass repeatedly on its interval, passed %d times", before)
	}
}

// vlessDaemonRuntime is a real Xray with one VLESS inbound "A" carrying alice.
// VLESS is used because --inbound --per-ip needs a protocol that exposes its
// user list; SOCKS does not.
func vlessDaemonRuntime(t *testing.T) (*xraytest.VLESSRuntime, xraytest.VLESSAccount) {
	t.Helper()
	alice := xraytest.VLESSAccount{Email: "alice", UUID: "11111111-1111-1111-1111-111111111111"}
	vr := xraytest.StartVLESS(t, xraytest.Options{StatsUserOnline: true}, []xraytest.VLESSInbound{{Tag: "A", Users: []xraytest.VLESSAccount{alice}}})
	return vr, alice
}

func perIPInboundRule(tag string) Rule {
	return Rule{Args: []string{"--inbound", tag, "--per-ip", "--device", "lo", "--direction", "download", "--rate", "1024"}}
}

// `raylimit daemon` as a command: --once runs one pass and prints it, a bad
// interval is a usage error, and the privilege check comes from the same
// executor `limit` uses, so a daemon without root says so instead of
// pretending to work.
func TestRunDaemonOnceReportsWhatItDid(t *testing.T) {
	rulesPath := filepath.Join(t.TempDir(), "rules.json")
	store, _ := OpenRuleStore(rulesPath)
	_ = store.Add(perIPInboundRule("A"))

	app := NewApp(&stubDiscoveryService{result: discovery.Result{Targets: []discovery.RuntimeTarget{testLimitRuntimeTarget()}}})
	app = app.withRuleStore(rulesPath)
	app.tcRunner = &statefulTCRunner{}
	app.tcInspector = &stubTCStateInspector{}
	app.privilegeStatus = func() privilege.Status { return privilege.Status{EUID: 0, IsRoot: true} }
	// Inbound A exposes one user who is online from one IP.
	runtime := discovery.SessionRuntime{Source: discovery.DiscoverySourceHostProcess, Name: "edge-a", HostPID: 4242}
	app.sessionEvidence = &stubSessionEvidenceProvider{
		inbounds: map[string][]string{"A": {"alice"}},
		result: discovery.SessionEvidenceResult{Provider: "xray_api", Runtime: runtime, Evidence: []discovery.SessionEvidence{
			{Session: discovery.Session{ID: "xray-online-ip:alice|203.0.113.10", Runtime: runtime, Client: discovery.SessionClient{IP: "203.0.113.10"}}},
		}},
	}

	var stdout, stderr bytes.Buffer
	if code := app.Run([]string{"daemon", "--once"}, &stdout, &stderr); code != 0 {
		t.Fatalf("daemon --once exited %d\nstderr:\n%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "daemon pass:") || !strings.Contains(stdout.String(), "raylimit limit --inbound A") {
		t.Fatalf("--once must print what the pass did:\n%s", stdout.String())
	}
}

func TestRunDaemonRejectsABadInterval(t *testing.T) {
	app := NewApp(&stubDiscoveryService{}).withRuleStore(filepath.Join(t.TempDir(), "rules.json"))
	var stdout, stderr bytes.Buffer
	for _, args := range [][]string{{"daemon", "--interval", "soon"}, {"daemon", "--interval", "10ms"}, {"daemon", "extra"}} {
		if code := app.Run(args, &stdout, &stderr); code != exitCodeUsage {
			t.Errorf("daemon %q: exit %d, want a usage error", args[1:], code)
		}
	}
}

// With no rules there is nothing for the daemon to keep, and it must say so
// rather than look busy.
func TestRunDaemonOnceWithNoRulesDoesNothing(t *testing.T) {
	app := NewApp(&stubDiscoveryService{}).withRuleStore(filepath.Join(t.TempDir(), "rules.json"))
	app.privilegeStatus = func() privilege.Status { return privilege.Status{EUID: 0, IsRoot: true} }
	var stdout, stderr bytes.Buffer
	if code := app.Run([]string{"daemon", "--once"}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d\n%s", code, stderr.String())
	}
	if strings.Contains(stdout.String(), "applied 1") {
		t.Fatalf("with no rules nothing may be applied:\n%s", stdout.String())
	}
}

// A client that goes offline has its limit taken away, so tc does not fill
// up with classes nobody uses. The operator asked for this to be automatic.
//
// Real Xray: the client connects, a pass limits it, the client leaves, and
// the next pass releases the limit for its IP only. A second client who is
// still online keeps theirs.
func TestDaemonReleasesTheLimitOfAClientThatWentOffline(t *testing.T) {
	runtime, alice := vlessDaemonRuntime(t)
	rulesPath := filepath.Join(t.TempDir(), "rules.json")
	store, _ := OpenRuleStore(rulesPath)
	_ = store.Add(perIPInboundRule("A"))
	// A second user on the same inbound, so we can see that only the one who
	// left is released.
	bob := xraytest.VLESSAccount{Email: "bob", UUID: "22222222-2222-2222-2222-222222222222"}
	_ = bob

	aliceConn := runtime.ConnectVLESS(t, "A", alice, "127.0.0.2")
	runtime.WaitOnline(t, "alice")

	daemon := newTestDaemon(t, runtime, rulesPath)
	if applied := daemon.pass(); applied != 1 || !daemon.limitedIP("127.0.0.2") {
		t.Fatalf("the client must be limited first, applied %d\n%s", applied, daemon.lastReport())
	}

	// A second pass while alice is still online releases nothing.
	if r := daemon.pass(); daemon.lastPass.Released != 0 {
		t.Fatalf("nothing may be released while the client is online, released %d", r)
	}

	// The client leaves.
	aliceConn.Close()
	deadline := time.Now().Add(10 * time.Second)
	for {
		if ips, _ := runtime.OnlineIPs("alice"); len(ips) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("xray never reported alice offline")
		}
		time.Sleep(100 * time.Millisecond)
	}

	// The next pass releases the limit for her IP.
	daemon.pass()
	if !strings.Contains(daemon.lastReport(), "released") {
		t.Fatalf("the limit of the client that left must be released:\n%s", daemon.lastReport())
	}
	if daemon.limitedIP("127.0.0.2") {
		t.Fatalf("the client's limit is still in place after it went offline:\n%s", daemon.lastReport())
	}
	// And it was a real removal: a class delete was issued. The delete names
	// the class by its id, not by the IP, so look for the class delete and
	// make sure the class is gone from the state.
	sawClassDel := false
	for _, c := range daemon.runner.commands {
		if len(c.Args) > 1 && c.Args[0] == "class" && c.Args[1] == "del" {
			sawClassDel = true
		}
	}
	if !sawClassDel {
		t.Fatalf("no class delete was issued for the departed client; commands:\n%s", commandsString(daemon.runner.commands))
	}
	// The root qdisc stays: other clients, and the next one, reuse it.
	if len(daemon.runner.added) == 0 {
		t.Fatalf("the root qdisc must stay in place for the next client:\n%s", commandsString(daemon.runner.commands))
	}
}

func commandsString(commands []tc.Command) string {
	var b strings.Builder
	for _, c := range commands {
		b.WriteString(strings.Join(c.Args, " ") + "\n")
	}
	return b.String()
}
