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
	d.pass()
	ticker := time.NewTicker(d.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.pass()
		}
	}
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

	target, reason, ok := d.findRuntime()
	report.Runtime = reason
	for _, rule := range rules {
		entry := daemonRuleLog{Rule: rule.String()}
		switch {
		case !ok:
			// No runtime, or more than one: the rule stays for a pass when
			// the question has one answer. Shaping a guess could throttle
			// the wrong Xray.
			entry.Outcome = "skipped"
			entry.Detail = reason
			report.Skipped++
		default:
			detail, applied, changed, online := d.applyRule(rule, target)
			entry.Detail = detail
			if released := d.releaseGone(rule, online); released > 0 {
				report.Released += released
				if entry.Detail != "" {
					entry.Detail += "; "
				}
				entry.Detail += fmt.Sprintf("%d limit(s) released for clients that went offline", released)
			}
			switch {
			case !applied:
				entry.Outcome = "failed"
				report.Failed++
			case changed:
				entry.Outcome = "applied"
				report.Applied++
			default:
				// The limit was already in place: the rule is kept, quietly.
				entry.Outcome = "kept"
				report.Kept++
			}
		}
		report.Rules = append(report.Rules, entry)
	}
	report.Passed = len(rules)
	return report.Applied
}

// findRuntime discovers the Xray runtime once per pass. It reports why it
// could not pick one: the daemon only acts on a question with one answer.
func (d *daemon) findRuntime() (discovery.RuntimeTarget, string, bool) {
	result, err := d.app.discovery.Discover(context.Background(), discovery.Request{})
	if err != nil {
		return discovery.RuntimeTarget{}, fmt.Sprintf("discovery failed: %v", err), false
	}
	targets := result.Targets
	if len(targets) == 0 {
		return discovery.RuntimeTarget{}, "no runtime found: no Xray process is running", false
	}
	if len(targets) > 1 {
		names := make([]string, 0, len(targets))
		for _, target := range targets {
			names = append(names, describeLimitRuntime(target))
		}
		sort.Strings(names)
		return discovery.RuntimeTarget{}, fmt.Sprintf("ambiguous: %d runtimes found (%s); select one in the rule with --name", len(targets), strings.Join(names, ", ")), false
	}
	return targets[0], "", true
}

// applyRule runs one rule against the runtime, the way `limit --execute`
// would. It returns what happened and whether the rule is in force.
func (d *daemon) applyRule(rule Rule, target discovery.RuntimeTarget) (string, bool, bool, []string) {
	options, _, err := parseLimitArgsWith(rule.Args, "rule", false)
	if err != nil {
		return err.Error(), false, false, nil
	}
	if options.runtime.Name != "" {
		// A rule may name its runtime; then the found one must be it. This
		// is the same comparison `limit --name` makes.
		if target.Identity.Name != options.runtime.Name {
			return fmt.Sprintf("runtime %q is not the one this pass found", options.runtime.Name), false, false, nil
		}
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
func (d *daemon) releaseGone(rule Rule, online []string) int {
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
		target, _, ok := d.findRuntime()
		if !ok {
			return released
		}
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
