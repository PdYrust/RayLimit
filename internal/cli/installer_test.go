package cli

// The installer scripts are shell and had no tests. They are how "automatic"
// reaches a server, so their behaviour is checked by running them for real:
// build a release directory, install it, update it, uninstall it, and look at
// what is left on disk. Everything runs under a private DESTDIR, so the host
// is never touched; the one thing DESTDIR cannot exercise, talking to a
// running systemd, is covered by the tests that check for it and skip.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// releaseDir builds a release directory for the given version from the
// working tree, the way `make package` does, and extracts its archive.
//
// The installer reads the version from the package's VERSION file, so the
// file is set for the build and restored afterwards.
func releaseDir(t *testing.T, version string) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	versionFile := filepath.Join(root, "VERSION")
	original, err := os.ReadFile(versionFile)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.WriteFile(versionFile, original, 0o644) })
	if err := os.WriteFile(versionFile, []byte(version+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	dist := t.TempDir()
	cmd := exec.Command("make", "package-one", "TARGET_OS=linux", "TARGET_ARCH=amd64", "DIST_DIR="+dist)
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("make package-one: %v\n%s", err, out)
	}
	archive := filepath.Join(dist, "raylimit_v"+version+"_linux_amd64.tar.gz")
	extract := t.TempDir()
	if out, err := exec.Command("tar", "-xzf", archive, "-C", extract).CombinedOutput(); err != nil {
		t.Fatalf("extract: %v\n%s", err, out)
	}
	dir := filepath.Join(extract, "raylimit_v"+version+"_linux_amd64")
	if _, err := os.Stat(filepath.Join(dir, "scripts", "install.sh")); err != nil {
		t.Fatalf("release directory is not laid out as the installer expects: %v", err)
	}
	return dir
}

// installerEnv is a private root to install into, so the host is untouched.
//
// The scripts take logical paths, where a file will live on the finished
// system (/var/lib/raylimit), and put DESTDIR in front of them themselves.
// A path already under the staging root would get DESTDIR twice, so the
// tests pass logical paths and look for the file under the root.
type installerEnv struct {
	root string
	// stateDir is the logical state directory, not the staged one.
	stateDir string
}

func newInstallerEnv(t *testing.T) installerEnv {
	t.Helper()
	return installerEnv{root: t.TempDir(), stateDir: "/var/lib/raylimit"}
}

func (e installerEnv) run(t *testing.T, script string, dir string, extra ...string) string {
	t.Helper()
	args := []string{"--package-dir", dir, "--no-sudo", "--destdir", e.root}
	args = append(args, extra...)
	cmd := exec.Command("sh", append([]string{filepath.Join(dir, "scripts", script)}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", script, extra, err, out)
	}
	return string(out)
}

// runInstalledScript runs the copy of a script that the installer placed in
// the staging root, which is what `update.sh` and `uninstall.sh` really are
// for an operator.
func (e installerEnv) runInstalled(t *testing.T, name string, extra ...string) (string, error) {
	t.Helper()
	script := filepath.Join(e.root, "usr", "local", "share", "raylimit", "scripts", name)
	args := append([]string{"--no-sudo", "--destdir", e.root}, extra...)
	out, err := exec.Command("sh", append([]string{script}, args...)...).CombinedOutput()
	return string(out), err
}

// staged is where a logical path ends up under the staging root.
func (e installerEnv) staged(logical string) string {
	return filepath.Join(e.root, logical)
}

// write puts a file at a logical path, as if it had been made on the host.
func (e installerEnv) write(t *testing.T, logical, body string) {
	t.Helper()
	path := e.staged(logical)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (e installerEnv) has(logical string) bool {
	_, err := os.Stat(e.staged(logical))
	return err == nil
}

func (e installerEnv) read(t *testing.T, logical string) string {
	t.Helper()
	body, err := os.ReadFile(e.staged(logical))
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// Installing puts every piece in place: the binary, the unit with this
// install's paths filled in, the state directory, and a manifest that
// remembers where they went.
func TestInstallerPutsEveryPieceInPlace(t *testing.T) {
	env := newInstallerEnv(t)
	dir := releaseDir(t, "9.9.9-test")
	env.run(t, "install.sh", dir)

	for _, path := range []string{
		"usr/local/bin/raylimit",
		"usr/local/share/raylimit/README.md",
		"usr/local/share/raylimit/scripts/installer-common.sh",
		"usr/local/share/raylimit/install.env",
		"var/lib/raylimit",
	} {
		if !env.has(path) {
			t.Errorf("install did not create %s", path)
		}
	}
	unit := env.read(t, "/etc/systemd/system/raylimit.service")
	if strings.Contains(unit, "__RAYLIMIT_") {
		t.Fatalf("the unit was installed with a placeholder unfilled:\n%s", unit)
	}
	if want := "ExecStart=/usr/local/bin/raylimit daemon"; !strings.Contains(unit, want) {
		t.Errorf("unit ExecStart is not the installed binary; want %q", want)
	}
	// The state directory the daemon writes to is the one the installer
	// created; if they disagree the daemon cannot store its rules.
	if !strings.Contains(unit, "StateDirectory=raylimit") {
		t.Error("unit does not name the state directory")
	}
	for _, key := range []string{"RAYLIMIT_VERSION=9.9.9-test", "RAYLIMIT_STATE_DIR=", "RAYLIMIT_UNIT_PATH="} {
		if !strings.Contains(env.read(t, "/usr/local/share/raylimit/install.env"), key) {
			t.Errorf("manifest is missing %s", key)
		}
	}
}

// --no-service installs the command and nothing that runs on boot; --no-start
// installs the service without a start.
func TestInstallerServiceSwitches(t *testing.T) {
	noService := newInstallerEnv(t)
	noService.run(t, "install.sh", releaseDir(t, "9.9.9-test"), "--no-service")
	if noService.has("/etc/systemd/system/raylimit.service") {
		t.Error("--no-service still installed the unit")
	}
	if !noService.has("/usr/local/bin/raylimit") {
		t.Error("--no-service did not install the binary")
	}

	noStart := newInstallerEnv(t)
	out := noStart.run(t, "install.sh", releaseDir(t, "9.9.9-test"), "--no-start")
	if !noStart.has("/etc/systemd/system/raylimit.service") {
		t.Error("--no-start did not install the unit")
	}
	// Under DESTDIR nothing is ever enabled, for either switch; the script
	// must say that rather than stay silent about the service.
	for _, want := range []string{"service is installed in the staging root and not enabled here"} {
		if !strings.Contains(out, want) {
			t.Errorf("install did not say what became of the service (wanted %q):\n%s", want, out)
		}
	}
	if strings.Contains(out, "enabled and started") {
		t.Errorf("install claimed to have enabled the service inside a staging root:\n%s", out)
	}
}

// An operator upgrading from a release that had no service must end up with
// the daemon running, or the upgrade silently leaves them without one. The
// service is enabled when it did not exist before, restarted when it was
// running, and left stopped when the operator had stopped it.
//
// DESTDIR cannot talk to systemd, so this checks the decision the script
// makes: what it writes into the staging root and what it reports. Talking
// to a real systemd is exercised by hand on a host that has one.
func TestInstallerUpdateEnablesTheServiceWhenThereWasNone(t *testing.T) {
	env := newInstallerEnv(t)
	old := releaseDir(t, "9.9.8-test")
	env.run(t, "install.sh", old, "--no-service")
	if env.has("/etc/systemd/system/raylimit.service") {
		t.Fatal("fixture: the old install should have no service")
	}

	// The installed update.sh is what an operator runs, against the new
	// release directory. The manifest carries the layout, so no paths.
	newDir := releaseDir(t, "9.9.9-test")
	out, err := env.runInstalled(t, "update.sh", "--package-dir", newDir)
	if err != nil {
		t.Fatalf("update.sh: %v\n%s", err, out)
	}
	if !env.has("/etc/systemd/system/raylimit.service") {
		t.Fatalf("updating from a release without a service left no service; the operator has no daemon after upgrading:\n%s", out)
	}
	if !strings.Contains(env.read(t, "/usr/local/share/raylimit/install.env"), "RAYLIMIT_VERSION=9.9.9-test") {
		t.Error("update did not record the new version")
	}
	// Staging cannot talk to systemd, so whether the service ends up
	// enabled is not visible here. What is visible is that the script does
	// not report having left a service stopped that never existed.
	if strings.Contains(out, "left stopped") {
		t.Errorf("updating from a release without a service reported the service as left stopped:\n%s", out)
	}
}

// Uninstalling takes the service away with the rest, and the rules unless
// asked to keep them. Nothing of the install may be left behind.
func TestInstallerUninstallRemovesEverything(t *testing.T) {
	env := newInstallerEnv(t)
	env.run(t, "install.sh", releaseDir(t, "9.9.9-test"))
	env.write(t, "/var/lib/raylimit/rules.json", `{"version":1,"rules":[]}`)

	// The installed uninstall.sh, as the docs tell an operator to run it.
	if out, err := env.runInstalled(t, "uninstall.sh"); err != nil {
		t.Fatalf("uninstall.sh: %v\n%s", err, out)
	}
	for _, path := range []string{
		"/usr/local/bin/raylimit",
		"/usr/local/share/raylimit/install.env",
		"/usr/local/share/raylimit/scripts/uninstall.sh",
		"/etc/systemd/system/raylimit.service",
		"/var/lib/raylimit/rules.json",
	} {
		if env.has(path) {
			t.Errorf("uninstall left %s behind", path)
		}
	}
}

// --keep-state keeps exactly the rules and nothing else.
func TestInstallerUninstallKeepStateKeepsTheRules(t *testing.T) {
	env := newInstallerEnv(t)
	env.run(t, "install.sh", releaseDir(t, "9.9.9-test"))
	env.write(t, "/var/lib/raylimit/rules.json", `{"version":1,"rules":[]}`)

	if out, err := env.runInstalled(t, "uninstall.sh", "--keep-state"); err != nil {
		t.Fatalf("uninstall.sh --keep-state: %v\n%s", err, out)
	}
	if !env.has("/var/lib/raylimit/rules.json") {
		t.Error("--keep-state removed the rules")
	}
	if env.has("/usr/local/bin/raylimit") {
		t.Error("--keep-state kept more than the rules: the binary is still there")
	}
	if body := env.read(t, "/var/lib/raylimit/rules.json"); body != `{"version":1,"rules":[]}` {
		t.Errorf("--keep-state changed the rules: %q", body)
	}
}

// The rules file belongs to the daemon; anything else an operator put next
// to it is not ours to delete.
func TestInstallerUninstallLeavesWhatItDidNotMake(t *testing.T) {
	env := newInstallerEnv(t)
	env.run(t, "install.sh", releaseDir(t, "9.9.9-test"))
	env.write(t, "/var/lib/raylimit/operator-notes.txt", "mine")
	if out, err := env.runInstalled(t, "uninstall.sh"); err != nil {
		t.Fatalf("uninstall.sh: %v\n%s", err, out)
	}
	if !env.has("/var/lib/raylimit/operator-notes.txt") {
		t.Error("uninstall deleted a file it did not create")
	}
}

// The scripts take logical paths and put DESTDIR in front themselves. A
// caller that passes the staged path must not end up with DESTDIR twice.
func TestInstallerPathsAreLogicalNotStaged(t *testing.T) {
	env := newInstallerEnv(t)
	// Pass the staged path, the way a careless caller would.
	env.run(t, "install.sh", releaseDir(t, "9.9.9-test"), "--state-dir", env.staged("/var/lib/raylimit"), "--unit-dir", env.staged("/etc/systemd/system"))
	doubled := filepath.Join(env.root, strings.TrimPrefix(env.root, "/"))
	if _, err := os.Stat(doubled); err == nil {
		t.Fatalf("DESTDIR was applied twice: %s exists. Pass logical paths, the scripts stage them.", doubled)
	}
}

// A path with a space in it is where an unquoted substitution breaks. The
// staging root is given a space on purpose, and update.sh, which substitutes
// the staged state directory, must still create it in the right place.
//
// The broken form does not fail loudly: the unquoted path splits at the
// first space, so the state directory is created at a prefix of the path,
// outside the staging root, and the script reports success. The test
// therefore checks where the directory ended up.
func TestInstallerSurvivesAPathWithASpace(t *testing.T) {
	env := newInstallerEnv(t)
	// t.TempDir() has no space; move the root to one that has, under a
	// parent the test owns so a stray directory is caught, not leaked.
	parent := t.TempDir()
	env.root = filepath.Join(parent, "release staging root")
	if err := os.MkdirAll(env.root, 0o755); err != nil {
		t.Fatal(err)
	}
	env.run(t, "install.sh", releaseDir(t, "9.9.8-test"))

	if out, err := env.runInstalled(t, "update.sh", "--package-dir", releaseDir(t, "9.9.9-test")); err != nil {
		t.Fatalf("update.sh with a space in the staging root: %v\n%s", err, out)
	}
	if !env.has("/etc/systemd/system/raylimit.service") {
		t.Error("update did not install the unit when the root has a space")
	}
	if !strings.Contains(env.read(t, "/usr/local/share/raylimit/install.env"), "RAYLIMIT_VERSION=9.9.9-test") {
		t.Error("update did not record the new version when the root has a space")
	}
	// The state directory the update creates must be the staged one.
	stagedState := filepath.Join(env.root, "var", "lib", "raylimit")
	if info, err := os.Stat(stagedState); err != nil || !info.IsDir() {
		t.Errorf("update did not create the state directory at %s", stagedState)
	}
	// A split path stops at the first space, so it creates a directory at
	// the prefix of the root's name, next to the root. That one place is
	// checked, and only it: watching all of /tmp would also catch whatever
	// the other test packages put there while this runs.
	splitPrefix := filepath.Join(parent, "release")
	if info, err := os.Stat(splitPrefix); err == nil && info.IsDir() {
		t.Errorf("a path with a space was split: update created %s", splitPrefix)
	}
}
