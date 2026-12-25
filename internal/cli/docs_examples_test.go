package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/PdYrust/RayLimit/internal/privilege"
)

// Every `raylimit ...` example in the docs must at least parse. The global
// overrides only work before the subcommand, and the docs twice showed them
// after it (`raylimit discover --xray-binary ...`), which fails with a usage
// error. This parses each documented command line so that cannot creep back.
func TestDocumentedCommandLinesParse(t *testing.T) {
	root := filepath.Join("..", "..")
	examples := documentedCommands(t, root)
	if len(examples) < 10 {
		t.Fatalf("expected to find documented commands, got %d", len(examples))
	}

	for _, example := range examples {
		args := strings.Fields(example)
		// Mirror what the real entrypoint does: global overrides first, then
		// the subcommand's own flags. A command that needs a runtime still
		// parses; it fails later with a discovery error (exit 1), not a usage
		// error (exit 2).
		overrides, remaining, err := splitGlobalOverrides(args)
		if err != nil {
			t.Errorf("documented command's global flags do not parse:\n  raylimit %s\n  %v", example, err)
			continue
		}
		// A documented command must at least parse. Commands that run once
		// are run, which also shows that a command which needs a runtime
		// fails later with a discovery error (exit 1) rather than a usage
		// error. A command that runs until stopped is run with --once: the
		// bare form would never return, and --once proves the command is
		// registered and its flags parse just the same.
		runArgs := remaining
		if len(remaining) > 0 && unboundedCommands[remaining[0]] {
			runArgs = append(append([]string{}, remaining...), "--once")
		}
		app := newParseOnlyApp()
		app.overrides = resolveOverrides(overrides)
		var stdout, stderr bytes.Buffer
		if code := app.Run(runArgs, &stdout, &stderr); code == exitCodeUsage {
			t.Errorf("documented command is rejected as a usage error:\n  raylimit %s\n  %s", example, firstLine(stderr.String()))
		}
	}
}

// unboundedCommands lists the documented commands that run until stopped.
// Running one of them from a test would hang the test.
var unboundedCommands = map[string]bool{
	"daemon": true,
}

// Global overrides must come before the subcommand; a documented command that
// puts one after it is wrong even if it happens to parse.
func TestDocumentedGlobalOverridesPrecedeTheSubcommand(t *testing.T) {
	root := filepath.Join("..", "..")
	// Keyed by flag name without the leading dashes, the way it is cut below.
	global := map[string]bool{"xray-binary": true, "container-cli": true, "tc-binary": true, "nft-binary": true, "log-level": true}
	subcommands := map[string]bool{"discover": true, "inspect": true, "limit": true, "version": true, "help": true}

	for _, example := range documentedCommands(t, root) {
		args := strings.Fields(example)
		seenSubcommand := ""
		for _, arg := range args {
			name, _, _ := strings.Cut(strings.TrimLeft(arg, "-"), "=")
			if global[name] && seenSubcommand != "" {
				t.Errorf("documented command puts a global override after the subcommand %q, where it is ignored:\n  raylimit %s", seenSubcommand, example)
			}
			if subcommands[arg] && seenSubcommand == "" {
				seenSubcommand = arg
			}
		}
	}
}

// documentedCommands returns every `raylimit ...` line in fenced bash blocks
// of the README, CONTRIBUTING and the docs pages.
func documentedCommands(t *testing.T, root string) []string {
	t.Helper()

	files, err := filepath.Glob(filepath.Join(root, "docs-site", "pages", "**", "*.mdx"))
	if err != nil {
		t.Fatalf("glob docs: %v", err)
	}
	files = append(files, filepath.Join(root, "README.md"), filepath.Join(root, "CONTRIBUTING.md"))
	command := regexp.MustCompile("^(?:sudo )?raylimit (.+)$")
	var commands []string
	for _, file := range files {
		body, err := os.ReadFile(file)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			t.Fatalf("read %s: %v", file, err)
		}
		inBlock := false
		var continuation string
		for _, raw := range strings.Split(string(body), "\n") {
			switch {
			case strings.HasPrefix(raw, "```"):
				inBlock = !inBlock
				continue
			case !inBlock:
				continue
			}
			// Join shell continuations so a command split over lines is one.
			line := continuation + strings.TrimSpace(raw)
			if strings.HasSuffix(line, "\\") {
				continuation = strings.TrimSuffix(line, "\\") + " "
				continue
			}
			continuation = ""
			m := command.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			// A synopsis or placeholder line is not a runnable example.
			if strings.ContainsAny(m[1], "<(|*") || m[1] == "..." {
				continue
			}
			commands = append(commands, m[1])
		}
	}
	return commands
}

// newParseOnlyApp returns an App whose discovery and tc never reach the host,
// so only argument parsing is exercised.
func newParseOnlyApp() App {
	app := NewApp(&stubDiscoveryService{})
	app.tcRunner = &stubTCRunner{}
	app.privilegeStatus = func() privilege.Status { return privilege.Status{EUID: 0, IsRoot: true} }
	return app
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(s, "\n")
	return s
}
