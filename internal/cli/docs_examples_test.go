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

// A link to a page that does not exist, or to a heading that was renamed,
// is a dead end for the reader and nothing warns about it. This resolves
// every relative link in the docs against the real files and headings.
func TestDocumentedLinksResolve(t *testing.T) {
	root := filepath.Join("..", "..", "docs-site", "pages")
	pages, err := filepath.Glob(filepath.Join(root, "**", "*.mdx"))
	if err != nil || len(pages) < 10 {
		t.Fatalf("find docs pages: %v (%d pages)", err, len(pages))
	}
	// The anchor of a heading is Next.js/Nextra's slug: lower case, punctuation
	// removed, spaces as dashes.
	headings := map[string]map[string]bool{}
	for _, page := range pages {
		set := map[string]bool{}
		for _, line := range strings.Split(readFile(t, page), "\n") {
			if h, ok := headingSlug(line); ok {
				set[h] = true
			}
		}
		headings[filepath.Clean(page)] = set
	}
	checked, broken := 0, 0
	for _, page := range pages {
		dir := filepath.Dir(page)
		for _, m := range regexp.MustCompile(`\]\(([^)#\s]+)(#[^)\s]+)?\)`).FindAllStringSubmatch(readFile(t, page), -1) {
			target, anchor := m[1], m[2]
			if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			checked++
			candidate := target
			if strings.HasPrefix(target, "/") {
				candidate = filepath.Join(root, strings.TrimPrefix(target, "/"))
			} else {
				candidate = filepath.Join(dir, target)
			}
			var resolved string
			for _, c := range []string{candidate, candidate + ".mdx", filepath.Join(candidate, "index.mdx")} {
				if info, err := os.Stat(c); err == nil && !info.IsDir() {
					resolved = c
					break
				}
			}
			if resolved == "" {
				t.Errorf("%s links to %q, which does not exist", filepath.Base(page), target)
				broken++
				continue
			}
			if anchor != "" && !headings[filepath.Clean(resolved)][strings.TrimPrefix(anchor, "#")] {
				t.Errorf("%s links to %s%s, and that page has no such heading", filepath.Base(page), target, anchor)
				broken++
			}
		}
	}
	if checked < 30 {
		t.Fatalf("expected to check dozens of links, checked %d; did the docs move?", checked)
	}
	if broken != 0 {
		t.Fatalf("%d broken link(s) in the docs", broken)
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

// headingSlug returns the anchor for a markdown heading line.
func headingSlug(line string) (string, bool) {
	if !strings.HasPrefix(line, "#") {
		return "", false
	}
	text := line[len("#"):]
	for strings.HasPrefix(text, "#") || strings.HasPrefix(text, " ") {
		text = text[1:]
	}
	// Only the heading text; drop a trailing closing hash.
	text = strings.TrimSpace(text)
	lower := strings.ToLower(text)
	lower = strings.ReplaceAll(lower, "`", "")
	var slug strings.Builder
	lastDash := false
	for _, r := range lower {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-':
			slug.WriteRune(r)
			lastDash = false
		case r == ' ':
			if !lastDash {
				slug.WriteRune('-')
				lastDash = true
			}
		default:
			// punctuation is dropped
		}
	}
	return strings.Trim(slug.String(), "-"), true
}

// The release notes live on GitHub and link to the docs site by absolute
// URL. A URL to a page that does not exist, or to a heading that was
// renamed, is what every reader who upgrades runs into, so the docs site's
// own base is resolved against the real pages and headings.
func TestReleaseNotesLinksResolve(t *testing.T) {
	notes, err := filepath.Glob(filepath.Join("..", "..", "release-notes", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join("..", "..", "docs-site", "pages")
	const site = "https://pdyrust.github.io/RayLimit/"
	headings := map[string]map[string]bool{}
	pages, _ := filepath.Glob(filepath.Join(root, "**", "*.mdx"))
	for _, page := range pages {
		set := map[string]bool{}
		for _, line := range strings.Split(readFile(t, page), "\n") {
			if h, ok := headingSlug(line); ok {
				set[h] = true
			}
		}
		headings[filepath.Clean(page)] = set
	}
	link := regexp.MustCompile(`\]\(([^)#\s]+)(#[^)\s]+)?\)`)
	checked := 0
	for _, note := range notes {
		for _, m := range link.FindAllStringSubmatch(readFile(t, note), -1) {
			target, anchor := m[1], m[2]
			if !strings.HasPrefix(target, site) {
				continue
			}
			// The site is exported with trailingSlash, so a page is served
			// from its directory: /limiters/ip/ is limiters/ip.mdx. The URL
			// in the notes must be the one that is served, not one the host
			// would have to redirect.
			rest := strings.TrimPrefix(target, site)
			if !strings.HasSuffix(rest, "/") && anchor != "" {
				t.Errorf("%s links to %s: a page on this site ends with a slash, before its anchor", filepath.Base(note), target)
			}
			checked++
			path := strings.TrimSuffix(rest, "/")
			var resolved string
			for _, c := range []string{filepath.Join(root, path) + ".mdx", filepath.Join(root, path), filepath.Join(root, path, "index.mdx")} {
				if info, err := os.Stat(c); err == nil && !info.IsDir() {
					resolved = c
					break
				}
			}
			if resolved == "" {
				t.Errorf("%s links to %s, and the docs have no such page", filepath.Base(note), target)
				continue
			}
			if anchor != "" && !headings[filepath.Clean(resolved)][strings.TrimPrefix(anchor, "#")] {
				t.Errorf("%s links to %s%s, and that page has no such heading", filepath.Base(note), target, anchor)
			}
		}
	}
	if len(notes) != 0 && checked == 0 {
		t.Fatalf("the release notes link nowhere into the docs; was the base URL %s changed?", site)
	}
}
