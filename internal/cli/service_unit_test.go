package cli

// The systemd unit is where "automatic" lives: if the service cannot see
// Xray, the daemon runs and does nothing, and nothing on the screen says so.
// These checks lock what makes it work and what keeps it contained.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func readServiceUnit(t *testing.T) string {
	t.Helper()
	body, err := os.ReadFile(filepath.Join("..", "..", "packaging", "raylimit.service"))
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// unitDirective returns the value of the last "name=value" assignment in
// the unit, ignoring comment lines.
func unitDirective(unit, name string) (string, bool) {
	var value string
	found := false
	for _, line := range strings.Split(unit, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || !strings.HasPrefix(line, name+"=") {
			continue
		}
		value = strings.TrimSpace(strings.TrimPrefix(line, name+"="))
		found = true
	}
	return value, found
}

// Without these the daemon is blind. With only CAP_NET_ADMIN, root inside
// the unit cannot read /proc/<pid>/exe or a config owned by another user in
// a 0700 panel directory, so discovery finds no runtime and every rule is
// skipped. Found by running the service for real.
func TestServiceUnitKeepsTheCapabilitiesTheDaemonNeedsToSeeXray(t *testing.T) {
	unit := readServiceUnit(t)
	bounding, ok := unitDirective(unit, "CapabilityBoundingSet")
	if !ok {
		t.Fatal("CapabilityBoundingSet is missing: the unit would run with every capability")
	}
	have := map[string]bool{}
	for _, cap := range strings.Fields(bounding) {
		have[cap] = true
	}
	for _, need := range []string{"CAP_NET_ADMIN", "CAP_SYS_PTRACE", "CAP_DAC_READ_SEARCH", "CAP_DAC_OVERRIDE"} {
		if !have[need] {
			t.Errorf("CapabilityBoundingSet must keep %s, or the daemon cannot see Xray; has: %s", need, bounding)
		}
	}
	// And nothing beyond: the unit is a daemon that shapes packets, not root.
	for cap := range have {
		switch cap {
		case "CAP_NET_ADMIN", "CAP_SYS_PTRACE", "CAP_DAC_READ_SEARCH", "CAP_DAC_OVERRIDE":
		default:
			t.Errorf("CapabilityBoundingSet grants %s, which the daemon does not need", cap)
		}
	}
	if ambient, ok := unitDirective(unit, "AmbientCapabilities"); !ok || !strings.Contains(ambient, "CAP_NET_ADMIN") {
		t.Errorf("AmbientCapabilities must carry CAP_NET_ADMIN so tc can shape; has %q", ambient)
	}
}

// The unit must stay a sandbox. Removing a restriction "to make it work"
// would hand the daemon the whole system.
func TestServiceUnitStaysContained(t *testing.T) {
	unit := readServiceUnit(t)
	// systemd spells a true boolean as yes, true, 1 or on.
	isTrue := func(value string) bool {
		switch value {
		case "yes", "true", "1", "on":
			return true
		}
		return false
	}
	for _, name := range []string{"NoNewPrivileges", "PrivateTmp", "ProtectKernelModules", "ProtectControlGroups", "RestrictNamespaces"} {
		got, ok := unitDirective(unit, name)
		if !ok {
			t.Errorf("%s is missing from the unit", name)
			continue
		}
		if !isTrue(got) {
			t.Errorf("%s = %q, want it on", name, got)
		}
	}
	if got, _ := unitDirective(unit, "ProtectSystem"); got != "strict" {
		t.Errorf("ProtectSystem = %q, want strict: the daemon writes only its state", got)
	}
	// ProtectHome is deliberately absent: Xray often runs from /root or
	// /home, and hiding those leaves /proc/<pid>/exe dangling.
	if got, ok := unitDirective(unit, "ProtectHome"); ok {
		t.Errorf("ProtectHome=%s would hide an Xray running under /root or /home; it must stay off", got)
	}
	// The rules are the only thing the daemon writes.
	if got, ok := unitDirective(unit, "StateDirectory"); !ok || got != "raylimit" {
		t.Errorf("StateDirectory must be raylimit, got %q", got)
	}
}

// The unit is a template: its two placeholders must be the only thing left
// to fill in, and the service must start the daemon and keep it running.
func TestServiceUnitTemplate(t *testing.T) {
	unit := readServiceUnit(t)
	// The installer fills in the binary; the state directory comes from
	// StateDirectory and needs no placeholder.
	if !strings.Contains(unit, "__RAYLIMIT_BINARY__") {
		t.Error("the template must carry __RAYLIMIT_BINARY__ for the installer to fill in")
	}
	// Any other placeholder would reach the installed unit unfilled.
	for _, field := range strings.Fields(unit) {
		if strings.HasPrefix(field, "__") && field != "__RAYLIMIT_BINARY__" {
			t.Errorf("unknown placeholder %q in the unit", field)
		}
	}
	if got, ok := unitDirective(unit, "ExecStart"); !ok || !strings.HasPrefix(got, "__RAYLIMIT_BINARY__ daemon") {
		t.Errorf("ExecStart must run the daemon from the installed binary, got %q", got)
	}
	// A service that gives up after one failure leaves the limits unkept.
	if got, _ := unitDirective(unit, "Restart"); got != "on-failure" {
		t.Errorf("Restart = %q, want on-failure: the daemon must come back if it dies", got)
	}
	// SIGTERM is what the loop exits on; another signal would kill it
	// mid-pass and leave a half-applied limit.
	if got, _ := unitDirective(unit, "KillSignal"); got != "SIGTERM" {
		t.Errorf("KillSignal = %q, want SIGTERM: the daemon stops cleanly on it", got)
	}
}

// Let systemd itself judge the unit, wherever systemd's tools are present.
// This catches a directive systemd no longer understands, which no amount
// of reading the file would.
func TestServiceUnitIsAcceptedBySystemd(t *testing.T) {
	analyze, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("systemd-analyze is not installed here")
	}
	unit := readServiceUnit(t)
	unit = strings.ReplaceAll(unit, "__RAYLIMIT_BINARY__", "/bin/true")
	unit = strings.ReplaceAll(unit, "__RAYLIMIT_STATE_DIR__", "/var/lib/raylimit")
	path := filepath.Join(t.TempDir(), "raylimit.service")
	if err := os.WriteFile(path, []byte(unit), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(analyze, "verify", path).CombinedOutput()
	if err != nil {
		t.Fatalf("systemd-analyze verify rejected the unit: %v\n%s", err, out)
	}
}
