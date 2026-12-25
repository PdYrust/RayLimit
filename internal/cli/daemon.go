package cli

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/PdYrust/RayLimit/internal/discovery"
	"github.com/PdYrust/RayLimit/internal/policy"
)

// DefaultDaemonInterval is how often the daemon brings the system in line
// with the rules. Five seconds is short enough that a client who connects is
// limited before it can pull much, and long enough that a hundred rules are
// not a load.
const DefaultDaemonInterval = 5 * time.Second

// daemon keeps the limits that the rules describe in place. A `limit` command
// shapes whoever is connected at that moment; clients who connect later, and
// limits lost to a reboot, are the daemon's job. Every pass it reads the
// rules, finds the Xray runtime, and runs each rule as if the operator had
// typed it again.
type daemon struct {
	app      App
	interval time.Duration
	// onPass, when set, is called after every pass; tests use it to observe
	// the loop without sleeping against it.
	onPass func()
	// onReport, when set, is called with the report of every pass whose
	// outcome differs from the previous one. The loop logs through it, so a
	// healthy system is silent and a change shows up in the journal.
	onReport func(daemonPassReport)

	lastPass daemonPassReport
	// limited is, per rule, the set of client IPs the rule has limited. A
	// client that is no longer online has its limit taken away, so tc does
	// not fill up with classes nobody uses. It is memory only: after a
	// restart of the daemon the set is rebuilt from the next pass, and any
	// limit left from before is harmless, as the client is gone.
	limited map[string]map[string]struct{}
	mu      sync.Mutex
}

// daemonPassReport is what one pass did.
type daemonPassReport struct {
	Passed int `json:"passed"`
	// Applied is rules that changed the system this pass; Kept is rules that
	// found their limit already in place.
	Applied int `json:"applied"`
	Kept    int `json:"kept"`
	// Released is limits taken away from clients that went offline.
	Released int             `json:"released"`
	Skipped  int             `json:"skipped"`
	Failed   int             `json:"failed"`
	Rules    []daemonRuleLog `json:"rules"`
	// Runtime is why a runtime was or was not found this pass.
	Runtime string `json:"runtime,omitempty"`
}

// daemonRuleLog is one rule's outcome in a pass.
type daemonRuleLog struct {
	Rule    string `json:"rule"`
	Outcome string `json:"outcome"` // applied, skipped, failed
	Detail  string `json:"detail,omitempty"`
}

func (r daemonPassReport) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "daemon pass: %d applied, %d already in place, %d released, %d skipped, %d failed\n", r.Applied, r.Kept, r.Released, r.Skipped, r.Failed)
	if r.Runtime != "" {
		fmt.Fprintf(&b, "  runtime: %s\n", r.Runtime)
	}
	for _, entry := range r.Rules {
		fmt.Fprintf(&b, "  %-8s %s\n", entry.Outcome, entry.Rule)
		if entry.Detail != "" {
			fmt.Fprintf(&b, "                    %s\n", entry.Detail)
		}
	}
	return b.String()
}

// newDaemon returns a daemon for the app. It runs the rules through the same
// code path as the command, so what a rule did when it was typed is what it
// does on every pass.
func newDaemon(app App, interval time.Duration) *daemon {
	return &daemon{app: app, interval: interval}
}

// Run passes once, then again every interval, until the context ends. A pass
// that fails is logged and the loop goes on: one bad rule must not stop the
// others from being kept.
func (d *daemon) Run(ctx context.Context) {
	// Report only on change: a daemon that is doing its job has nothing to
	// say every five seconds, and one that floods the journal hides the line
	// that matters.
	var previous daemonOutcome
	report := func() {
		current := d.lastPass.outcome()
		if d.onReport != nil && current != previous {
			previous = current
			d.onReport(d.lastPass)
		}
	}
	d.pass()
	report()
	ticker := time.NewTicker(d.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.pass()
			report()
		}
	}
}

// daemonOutcome is what a pass's report boils down to for change detection.
type daemonOutcome struct {
	applied, kept, released, skipped, failed int
	runtime                                  string
}

func (r daemonPassReport) outcome() daemonOutcome {
	return daemonOutcome{
		applied: r.Applied, kept: r.Kept, released: r.Released, skipped: r.Skipped, failed: r.Failed,
		runtime: r.Runtime,
	}
}

// hasTrouble reports whether the pass has something an operator must see.
func (r daemonPassReport) hasTrouble() bool {
	return r.Failed != 0 || r.Skipped != 0
}

// pass brings the system in line with the rules once and returns how many
// rules it applied.
func (d *daemon) pass() int {
	report := daemonPassReport{}
	defer func() {
		d.lastPass = report
		if d.onPass != nil {
			d.onPass()
		}
	}()

	store, err := OpenRuleStore(d.app.rulesPath)
	if err != nil {
		report.Rules = append(report.Rules, daemonRuleLog{Outcome: "failed", Detail: err.Error()})
		return 0
	}
	rules, err := store.List()
	if err != nil {
		report.Rules = append(report.Rules, daemonRuleLog{Outcome: "failed", Detail: err.Error()})
		return 0
	}
	if len(rules) == 0 {
		return 0
	}

	targets, reason := d.findRuntimes()
	report.Runtime = reason
	for _, rule := range rules {
		entry := daemonRuleLog{Rule: rule.String()}
		// A rule runs on every runtime it is about: the one it names, or
		// the only one there is. With several and no name it is skipped,
		// because shaping a guess could throttle the wrong Xray.
		matched, skip := d.ruleTargets(rule, targets)
		if skip != "" {
			entry.Outcome, entry.Detail = "skipped", skip
			report.Skipped++
			report.Rules = append(report.Rules, entry)
			continue
		}
		outcomes := make([]string, 0, len(matched))
		appliedAny, failedAny := false, false
		for _, target := range matched {
			detail, applied, changed, online := d.applyRule(rule, target)
			if released := d.releaseGone(rule, online, target); released > 0 {
				report.Released += released
				if detail != "" {
					detail += "; "
				}
				detail += fmt.Sprintf("%d limit(s) released for clients that went offline", released)
			}
			switch {
			case !applied:
				failedAny = true
				outcomes = append(outcomes, "failed: "+detail)
			case changed:
				appliedAny = true
				outcomes = append(outcomes, "applied "+detail)
			default:
				outcomes = append(outcomes, "already in place")
			}
		}
		entry.Detail = strings.Join(outcomes, "; ")
		switch {
		case failedAny:
			entry.Outcome = "failed"
			report.Failed++
		case appliedAny:
			entry.Outcome = "applied"
			report.Applied++
		default:
			// The limit was already in place: the rule is kept, quietly.
			entry.Outcome = "kept"
			report.Kept++
		}
		report.Rules = append(report.Rules, entry)
	}
	report.Passed = len(rules)
	return report.Applied
}

// ruleTargets returns the runtimes a rule is about, or a reason to skip it.
// A rule that names a runtime is about that one only; a rule without a name
// is about the only runtime there is.
func (d *daemon) ruleTargets(rule Rule, targets []discovery.RuntimeTarget) ([]discovery.RuntimeTarget, string) {
	options, _, err := parseLimitArgsWith(rule.Args, "rule", false)
	if err != nil {
		return nil, err.Error()
	}
	if len(targets) == 0 {
		return nil, "no runtime found: no Xray process is running"
	}
	if name := options.runtime.Name; name != "" {
		matched := make([]discovery.RuntimeTarget, 0, 1)
		for _, target := range targets {
			if runtimeMatchesName(target, name) {
				matched = append(matched, target)
			}
		}
		if len(matched) == 0 {
			return nil, fmt.Sprintf("no runtime matches --name %q on this pass", name)
		}
		return matched, ""
	}
	if len(targets) > 1 {
		return nil, "ambiguous"
	}
	return targets, ""
}

// findRuntimes discovers the Xray runtimes once per pass. It reports why
// nothing can be picked when that is the case: the daemon only acts where
// the question has an answer.
func (d *daemon) findRuntimes() ([]discovery.RuntimeTarget, string) {
	result, err := d.app.discovery.Discover(context.Background(), discovery.Request{})
	if err != nil {
		return nil, fmt.Sprintf("discovery failed: %v", err)
	}
	targets := result.Targets
	switch len(targets) {
	case 0:
		return nil, "no runtime found: no Xray process is running"
	case 1:
		return targets, ""
	default:
		hints := make([]string, 0, len(targets))
		for _, target := range targets {
			hints = append(hints, runtimeSelectorHint(target))
		}
		sort.Strings(hints)
		return targets, fmt.Sprintf("ambiguous: %d runtimes found; a rule without --name is skipped, name one with --name and one of: %s", len(targets), strings.Join(hints, "  "))
	}
}

// runtimeSelectorHint returns a --name value that selects exactly this
// runtime. It is what the ambiguity report tells the operator to write, so
// it must be something --name really matches and that stays the same across
// restarts: the config the runtime runs, else the binary, else its name.
func runtimeSelectorHint(target discovery.RuntimeTarget) string {
	if target.HostProcess != nil {
		for _, path := range target.HostProcess.ResolvedConfigPaths {
			if path != "" {
				return path
			}
		}
		if path := strings.TrimSpace(target.HostProcess.ExecutablePath); path != "" {
			return path
		}
	}
	if target.Identity.Name != "" {
		return target.Identity.Name
	}
	if target.DockerContainer != nil && target.DockerContainer.Name != "" {
		return target.DockerContainer.Name
	}
	return describeLimitRuntime(target)
}

// applyRule runs one rule against the runtime, the way `limit --execute`
// would. It returns what happened and whether the rule is in force.
func (d *daemon) applyRule(rule Rule, target discovery.RuntimeTarget) (string, bool, bool, []string) {
	options, _, err := parseLimitArgsWith(rule.Args, "rule", false)
	if err != nil {
		return err.Error(), false, false, nil
	}
	options.execute = true
	// The daemon is the one thing that repeats, so a run may find the limit
	// already in place; that is success, not a failure.
	options.allowMissingTCState = true
	options.privilegeProbe = newCachedTCPrivilegeProbe(d.app.tcRunner, d.app.overrides.tcBinary)
	options.operation = limitOperationApply

	ctx := context.Background()
	if _, err := d.app.sessionRuntimeFor(ctx, target); err != nil {
		return err.Error(), false, false, nil
	}
	report, execErr := d.app.limitReport(ctx, target, options, nil)
	if execErr != nil {
		return execErr.Error(), false, false, nil
	}
	if report.ExecutionBlocked {
		return report.ExecutionNote, false, false, nil
	}
	// "In force" means the rule had nothing left to do. A pass that found no
	// client yet planned work and did it; a pass that found the limit
	// already in place planned none. Both are the rule being kept.
	return report.ExecutionNote, true, ruleChanged(report), d.onlineNow(report, options)
}

// onlineNow returns the client IPs this pass found for the rule. Only the
// per-IP forms expand to individual clients; a rule for one address is
// always about that one address, and an --ip all shared baseline has none.
func (d *daemon) onlineNow(report limitReport, options limitOptions) []string {
	if options.target.PerIP || options.target.NormalizedIPAggregation() == policy.IPAggregationModePerIP {
		if report.PerIPExpansion != nil {
			return report.PerIPExpansion.ClientIPs
		}
		return nil
	}
	if options.target.IP != "" && options.target.IP != "all" {
		return []string{options.target.IP}
	}
	return nil
}

// releaseGone takes away the limits a rule gave to clients that are no
// longer online, and returns how many it released. A client that is still
// online is remembered; one that was remembered and is gone is released.
func (d *daemon) releaseGone(rule Rule, online []string, target discovery.RuntimeTarget) int {
	d.mu.Lock()
	if d.limited == nil {
		d.limited = map[string]map[string]struct{}{}
	}
	key := rule.Key()
	known := d.limited[key]
	if known == nil {
		known = map[string]struct{}{}
		d.limited[key] = known
	}
	var gone []string
	for ip := range known {
		if !slices.Contains(online, ip) {
			gone = append(gone, ip)
		}
	}
	for _, ip := range online {
		known[ip] = struct{}{}
	}
	d.mu.Unlock()

	// Nothing to release for a client that was never limited.
	if len(gone) == 0 {
		return 0
	}
	options, _, err := parseLimitArgsWith(rule.Args, "rule", false)
	if err != nil {
		return 0
	}
	options.operation = limitOperationRemove
	options.execute = true
	options.allowMissingTCState = true
	options.privilegeProbe = newCachedTCPrivilegeProbe(d.app.tcRunner, d.app.overrides.tcBinary)
	released := 0
	for _, ip := range gone {
		// Remove the limit the way the command would for that one address.
		removeOptions := options
		removeOptions.target = limitTargetSelection{IP: ip}
		report, execErr := d.app.limitReport(context.Background(), target, removeOptions, nil)
		if execErr != nil || report.ExecutionBlocked {
			// Leave it remembered: the next pass tries again. Saying it was
			// released when nothing was deleted would hide a limit that is
			// still there.
			continue
		}
		// Forget it either way. If there was nothing to delete the limit
		// was already gone, and counting that as a release would inflate the
		// number; only a real deletion counts.
		d.mu.Lock()
		delete(known, ip)
		d.mu.Unlock()
		if len(report.Results) > 0 {
			released++
		}
	}
	return released
}

// ruleChanged reports whether applying the rule actually issued a change, as
// opposed to finding the limit already in place. The daemon counts these
// separately so a quiet system reads as quiet.
func ruleChanged(report limitReport) bool {
	return report.hasPlannedWork() && !report.noOp() && len(report.Results) > 0
}

// ErrNoRules is returned by a daemon start when nothing is stored yet.
var ErrNoRules = errors.New("no rules are stored yet: add one with `raylimit limit ... --execute`")
