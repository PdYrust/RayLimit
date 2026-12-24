package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PdYrust/RayLimit/internal/discovery"
	"github.com/PdYrust/RayLimit/internal/privilege"
)

// A rule is one `raylimit limit` invocation, kept so the daemon can re-run
// it. The daemon needs to know what should be limited, and nothing in
// RayLimit persisted anything before: after a reboot every limit was gone
// and so was the knowledge of which ones to put back.
//
// The store is one JSON file, rewritten whole on every change through a
// temp file and a rename, so a crash mid-write leaves either the old rules
// or the new ones, never a half file.
func TestRuleStoreAddListRemove(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.json")

	store, err := OpenRuleStore(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	rules, err := store.List()
	if err != nil || len(rules) != 0 {
		t.Fatalf("a fresh store must be empty: %v %v", rules, err)
	}

	in10m := Rule{Args: []string{"--inbound", "in-10m", "--per-ip", "--device", "eth0", "--direction", "download", "--rate", "1310720"}}
	in1m := Rule{Args: []string{"--inbound", "in-1m", "--per-ip", "--device", "eth0", "--direction", "download", "--rate", "131072"}}
	for _, rule := range []Rule{in10m, in1m} {
		if err := store.Add(rule); err != nil {
			t.Fatalf("add: %v", err)
		}
	}

	// Adding the same rule again is a no-op, not a duplicate.
	if err := store.Add(in10m); err != nil {
		t.Fatalf("re-add: %v", err)
	}
	rules, err = store.List()
	if err != nil || len(rules) != 2 {
		t.Fatalf("after adding two rules and re-adding one: %d rules, %v", len(rules), err)
	}

	// Rules survive reopening, which is the whole point.
	reopened, err := OpenRuleStore(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	rules, err = reopened.List()
	if err != nil || len(rules) != 2 {
		t.Fatalf("after reopening: %d rules, %v", len(rules), err)
	}
	if len(rules[0].Args) != len(in10m.Args) {
		t.Fatalf("rule came back changed: %#v", rules[0])
	}

	if err := reopened.Remove(in1m); err != nil {
		t.Fatalf("remove: %v", err)
	}
	rules, err = reopened.List()
	if err != nil || len(rules) != 1 {
		t.Fatalf("after removing one: %d rules, %v", len(rules), err)
	}
	// Removing one that is not there is fine: the goal is that it is gone.
	if err := reopened.Remove(in1m); err != nil {
		t.Fatalf("removing a missing rule must not fail: %v", err)
	}
}

// A rule is whatever `raylimit limit` accepts. The store must not silently
// keep something the CLI would reject, or the daemon would fail on every
// pass; it validates through the same parser the command uses.
func TestRuleStoreRejectsWhatLimitRejects(t *testing.T) {
	store, err := OpenRuleStore(filepath.Join(t.TempDir(), "rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Rule{
		{Args: []string{"discover"}},                                          // not a limit
		{Args: []string{"limit", "--rate", "1048576"}},                        // no target
		{Args: []string{"limit", "--inbound", "a", "--rate", "not-a-number"}}, // bad rate
		{Args: nil}, // empty
	} {
		if err := store.Add(bad); err == nil {
			t.Errorf("the store accepted %q, which `limit` rejects", bad.Args)
		}
	}
	// A rule that would take a limit away has no place in a store whose
	// job is to keep limits on; removing the rule is how it goes away.
	for _, onceOnly := range []Rule{
		{Args: []string{"limit", "--inbound", "a", "--rate", "1048576", "--remove"}},
		{Args: []string{"limit", "--pid", "4242", "--ip", "203.0.113.10", "--device", "eth0", "--direction", "upload", "--rate", "1048576"}},
		{Args: []string{"limit", "--container", "abc123", "--ip", "203.0.113.10", "--device", "eth0", "--direction", "upload", "--rate", "1048576"}},
	} {
		// strip the leading word: a rule is stored without "limit"
		args := onceOnly.Args[1:]
		if err := store.Add(Rule{Args: args}); err == nil {
			t.Errorf("the store accepted %q: it goes stale or undoes limits", args)
		}
	}
	// A rule without a leading "limit" is the stored form.
	ok := Rule{Args: []string{"--inbound", "a", "--per-ip", "--device", "eth0", "--direction", "download", "--rate", "1048576"}}
	if err := store.Add(ok); err != nil {
		t.Fatalf("a valid rule was refused: %v", err)
	}
}

// A corrupt or half-written file must be reported, never read as "no rules":
// silently starting from empty would drop every limit on the next pass.
func TestRuleStoreRefusesACorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	if err := os.WriteFile(path, []byte(`{"rules":[{"args":["limit"`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenRuleStore(path); err == nil {
		t.Fatal("a truncated rules file was accepted as an empty store")
	}
	if store, err := OpenRuleStore(path); err == nil {
		_ = store
		t.Fatal("second open")
	} else if !errors.Is(err, ErrRuleStoreCorrupt) {
		t.Fatalf("the error should say the file is corrupt, got %v", err)
	}
}

// `limit --execute` stores a rule and `limit --remove` takes it away, so the
// two must agree on which rule a command is about. The rule leaves out what
// only decides how one run reports, and the runtime selector the daemon
// supplies itself; --pid in particular must not leak in, or the rule would
// go stale on the next restart.
func TestRuleFromOptionsMatchesWhatALimitCommandMeans(t *testing.T) {
	options, _, err := parseLimitArgsWith([]string{
		"--pid", "4242", "--inbound", "in-10m", "--per-ip", "--device", "eth0", "--direction", "download", "--rate", "1310720", "--format", "json",
	}, "limit", true)
	if err != nil {
		t.Fatal(err)
	}
	options.execute = true
	rule := RuleFromOptions(options)
	want := []string{"--inbound", "in-10m", "--per-ip", "--device", "eth0", "--direction", "download", "--rate", "1310720"}
	if strings.Join(rule.Args, " ") != strings.Join(want, " ") {
		t.Fatalf("rule args = %q, want %q", rule.Args, want)
	}
	if err := rule.Validate(); err != nil {
		t.Fatalf("the rule a limit command stores must itself be valid: %v", err)
	}

	// An --ip all shared rule and a specific-ip unlimited one round-trip too.
	for _, tc := range []struct{ args, want []string }{
		{[]string{"--pid", "1", "--ip", "all", "--device", "eth0", "--direction", "upload", "--rate", "1048576"},
			[]string{"--ip", "all", "--device", "eth0", "--direction", "upload", "--rate", "1048576"}},
		{[]string{"--pid", "1", "--ip", "203.0.113.10", "--device", "eth0", "--direction", "upload", "--unlimited"},
			[]string{"--ip", "203.0.113.10", "--device", "eth0", "--direction", "upload", "--unlimited"}},
		{[]string{"--pid", "1", "--ip", "all", "--ip-aggregation", "per_ip", "--device", "eth0", "--direction", "upload", "--rate", "1048576"},
			[]string{"--ip", "all", "--ip-aggregation", "per_ip", "--device", "eth0", "--direction", "upload", "--rate", "1048576"}},
	} {
		options, _, err := parseLimitArgsWith(tc.args, "limit", true)
		if err != nil {
			t.Fatal(err)
		}
		if got := RuleFromOptions(options).Args; strings.Join(got, " ") != strings.Join(tc.want, " ") {
			t.Errorf("args = %q, want %q", got, tc.want)
		}
	}
}

// `limit --execute` says "this limit should be", so the daemon is told too:
// the rule is stored. A dry run changes nothing, on the system or in the
// store. `--remove` takes the rule away, so the daemon stops re-applying a
// limit the operator just asked to drop. `--once` executes without storing,
// for a limit that is meant to be temporary.
func TestRunLimitStoresAndRemovesTheRule(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")

	newLimitApp := func() App {
		service := &stubDiscoveryService{result: discovery.Result{Targets: []discovery.RuntimeTarget{testLimitRuntimeTarget()}}}
		app := NewApp(service)
		app.tcRunner = &stubTCRunner{}
		app.tcInspector = &stubTCStateInspector{}
		app.privilegeStatus = func() privilege.Status { return privilege.Status{EUID: 0, IsRoot: true} }
		app.sessionEvidence = &stubSessionEvidenceProvider{}
		return app.withRuleStore(path)
	}
	run := func(app App, args ...string) int {
		var stdout, stderr bytes.Buffer
		return app.Run(append([]string{"limit", "--pid", "4242", "--ip", "203.0.113.10", "--device", "eth0", "--direction", "upload"}, args...), &stdout, &stderr)
	}
	rule := Rule{Args: []string{"--ip", "203.0.113.10", "--device", "eth0", "--direction", "upload", "--rate", "1048576"}}

	// Dry run: nothing stored.
	if code := run(newLimitApp(), "--rate", "1048576"); code != 0 {
		t.Fatalf("dry run exited %d", code)
	}
	if store, _ := OpenRuleStore(path); store != nil {
		if rules, _ := store.List(); len(rules) != 0 {
			t.Fatalf("a dry run must not store a rule, got %q", rules)
		}
	}

	// Execute: stored.
	if code := run(newLimitApp(), "--rate", "1048576", "--execute"); code != 0 {
		t.Fatalf("execute exited %d", code)
	}
	store, err := OpenRuleStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if rules, _ := store.List(); len(rules) != 1 || rules[0].Key() != rule.Key() {
		t.Fatalf("--execute must store the rule, got %q", rules)
	}

	// --once: executed but not stored (a second, different limit).
	if code := run(newLimitApp(), "--rate", "2097152", "--execute", "--once"); code != 0 {
		t.Fatalf("--once exited %d", code)
	}
	if rules, _ := store.List(); len(rules) != 1 {
		t.Fatalf("--once must not store a rule, got %q", rules)
	}

	// Remove: the rule is gone, so the daemon stops re-applying it.
	if code := run(newLimitApp(), "--remove", "--execute"); code != 0 {
		t.Fatalf("remove exited %d", code)
	}
	if rules, _ := store.List(); len(rules) != 0 {
		t.Fatalf("--remove must take the rule away, got %q", rules)
	}
}
