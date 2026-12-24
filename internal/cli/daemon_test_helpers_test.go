package cli

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/PdYrust/RayLimit/internal/discovery"
	"github.com/PdYrust/RayLimit/internal/privilege"
	"github.com/PdYrust/RayLimit/internal/tc"
	"github.com/PdYrust/RayLimit/internal/xraytest"
)

// statefulTCRunner is a tc stand-in that remembers what was added, so a
// second pass sees the limit already in place the way the kernel would. It
// answers state reads from what it holds and records every command.
//
// It is deliberately dumb about tc: a class or filter exists if it was
// added and not deleted since. What it proves is that the daemon issues the
// right commands for the right client, not that htb works; that is for the
// live execute tests on an htb kernel.
type statefulTCRunner struct {
	mu       sync.Mutex
	commands []tc.Command
	added    []tc.Command
}

func (s *statefulTCRunner) Run(_ context.Context, command tc.Command) (tc.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.commands = append(s.commands, command)
	// A tc command is "<object> <verb> ...", for example "class replace dev
	// lo ...". The verb is the second word.
	verb, subject := tcVerb(command.Args)
	switch verb {
	case "add", "replace", "change":
		s.added = append(s.added, command)
		_ = subject
	case "del", "delete":
		kept := s.added[:0]
		for _, c := range s.added {
			if !sameObject(c, command) {
				kept = append(kept, c)
			}
		}
		s.added = kept
	}
	return tc.Result{Step: "stub", Command: command, Stdout: "[]"}, nil
}

// tcVerb returns the verb and the object kind of a tc command's arguments.
func tcVerb(args []string) (verb, subject string) {
	if len(args) < 2 {
		return "", ""
	}
	return args[1], args[0]
}

// sameObject says two tc commands name the same class or filter, by kind and
// by every identifier argument they share.
func sameObject(a, b tc.Command) bool {
	if len(a.Args) < 3 || len(b.Args) < 3 || a.Args[1] != b.Args[1] {
		return false
	}
	for _, x := range a.Args {
		if isHandleOrPref(x) {
			for _, y := range b.Args {
				if x == y {
					return true
				}
			}
		}
	}
	return false
}

func isHandleOrPref(s string) bool {
	return strings.Contains(s, ":") || strings.HasPrefix(s, "pref")
}

// shaped returns whether a class or filter naming the client IP exists now:
// it was added and not deleted since. Only filter commands carry the IP, as
// a u32 match.
func (s *statefulTCRunner) shaped(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.added {
		if len(c.Args) < 1 || c.Args[0] != "filter" {
			continue
		}
		for _, a := range c.Args {
			if a == ip+"/32" || a == ip+"/128" || a == ip {
				return true
			}
		}
	}
	return false
}

// testDaemon is a daemon wired to a real Xray and a stateful tc runner.
type testDaemon struct {
	*daemon
	runtime *xraytest.Runtime
	runner  *statefulTCRunner
}

func newTestDaemon(t *testing.T, vr *xraytest.VLESSRuntime, rulesPath string) *testDaemon {
	t.Helper()
	return newTestDaemonWithTargets(t, rulesPath, nil, vr.Runtime)
}

func newTestDaemonWithTargets(t *testing.T, rulesPath string, targets []discovery.RuntimeTarget, runtimes ...*xraytest.Runtime) *testDaemon {
	t.Helper()
	app := newAppWithOverrides(cliOverrides{})
	app.rulesPath = rulesPath
	runner := &statefulTCRunner{}
	app.tcRunner = runner
	app.tcInspector = &stubTCStateInspector{}
	app.privilegeStatus = func() privilege.Status { return privilege.Status{EUID: 0, IsRoot: true} }
	app.apiDetector = dockerlessAPIDetector()
	var runtime *xraytest.Runtime
	if len(runtimes) > 0 {
		runtime = runtimes[0]
		app.overrides.xrayBinary = runtime.Binary
		// Only this test's Xray is a candidate: other tests in the same
		// package run their own Xray at the same time, and a daemon that saw
		// them all would rightly refuse to pick one.
		app.discovery = discovery.NewService(singleRuntimeProvider{target: runtimeTargetFor(runtime)})
	} else {
		service := &stubDiscoveryService{result: discovery.Result{Targets: targets}}
		app.discovery = service
		app.sessionEvidence = &stubSessionEvidenceProvider{}
	}
	d := newDaemon(app, DefaultDaemonInterval)
	return &testDaemon{daemon: d, runtime: runtime, runner: runner}
}

func (d *testDaemon) pass() int                { return d.daemon.pass() }
func (d *testDaemon) lastReport() string       { return d.daemon.lastPass.String() }
func (d *testDaemon) limitedIP(ip string) bool { return d.runner.shaped(ip) }

func (d *testDaemon) String() string { return fmt.Sprint(d.lastPass) }

// singleRuntimeProvider is a discovery provider that reports exactly one
// runtime: the Xray this test started, with its real pid, config path and
// binary, so everything downstream of discovery is real.
type singleRuntimeProvider struct {
	target discovery.RuntimeTarget
}

func (p singleRuntimeProvider) Name() string { return "single" }
func (p singleRuntimeProvider) Source() discovery.DiscoverySource {
	return discovery.DiscoverySourceHostProcess
}
func (p singleRuntimeProvider) Discover(context.Context, discovery.Request) (discovery.ProviderResult, error) {
	return discovery.ProviderResult{Targets: []discovery.RuntimeTarget{p.target}}, nil
}

func runtimeTargetFor(runtime *xraytest.Runtime) discovery.RuntimeTarget {
	return discovery.RuntimeTarget{
		Source: discovery.DiscoverySourceHostProcess,
		Identity: discovery.RuntimeIdentity{
			Binary: filepath.Base(runtime.Binary),
		},
		HostProcess: &discovery.HostProcessCandidate{
			PID:                 runtime.PID,
			ExecutablePath:      runtime.Binary,
			ResolvedConfigPaths: []string{runtime.Config},
		},
	}
}
