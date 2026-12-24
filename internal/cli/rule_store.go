package cli

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/PdYrust/RayLimit/internal/buildinfo"
)

// Rule is one `raylimit limit` invocation, kept so the daemon can re-run it.
//
// RayLimit used to keep nothing: a limit lived in tc until the reboot, and
// nothing remembered which limits should be there. A rule is what the daemon
// re-applies on every pass, so it is stored as exactly the arguments a person
// would type. Anything `limit` can do, the daemon can keep doing.
type Rule struct {
	// Args is the invocation without the leading "limit".
	Args []string `json:"args"`
}

// Key identifies a rule: the same arguments are the same rule, so re-adding
// one is a no-op instead of a duplicate the daemon would run twice.
func (r Rule) Key() string {
	return strings.Join(r.Args, "\x00")
}

// String renders the rule as the command a person would type.
func (r Rule) String() string {
	return buildinfo.BinaryName + " limit " + strings.Join(r.Args, " ")
}

// Validate checks the rule through the same parser `limit` uses, so the
// store never keeps something the command would reject: the daemon would
// then fail on every pass. It also refuses the flags that make sense once
// but not on every pass.
func (r Rule) Validate() error {
	if len(r.Args) == 0 {
		return errors.New("a rule needs the arguments of a limit")
	}
	options, flags, err := parseLimitArgsWith(r.Args, "rule", false)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return errors.New("a rule cannot be --help")
		}
		return err
	}
	if options.operation == limitOperationRemove {
		return errors.New("a rule cannot be --remove: removing the rule is how a limit is taken away")
	}
	// A pid changes on every restart and a container id on every recreate, so
	// a rule pinned to either would go stale and then match nothing.
	if flagWasSet(flags, "pid") || flagWasSet(flags, "container") {
		return errors.New("a rule cannot select the runtime by --pid or --container: those change on restart; use --name, or no selector when only one runtime exists")
	}
	return nil
}

// RuleFromOptions builds the rule a `limit` invocation corresponds to: the
// arguments without the ones that decide how this one run reports, and
// without the runtime selector, which the daemon supplies itself. It is
// what `limit --execute` stores and what `limit --remove` takes away, so
// both agree on which rule a command is about.
func RuleFromOptions(options limitOptions) Rule {
	args := []string{}
	appendFlag := func(name, value string) {
		if value != "" {
			args = append(args, name, value)
		}
	}
	appendFlag("--name", options.runtime.Name)
	if options.target.IP != "" {
		appendFlag("--ip", options.target.IP)
	}
	if options.target.IPAggregation != "" {
		appendFlag("--ip-aggregation", string(options.target.IPAggregation))
	}
	appendFlag("--inbound", options.target.Inbound)
	appendFlag("--outbound", options.target.Outbound)
	if options.target.PerIP {
		args = append(args, "--per-ip")
	}
	appendFlag("--device", options.device)
	appendFlag("--direction", string(options.direction))
	if options.unlimited {
		args = append(args, "--unlimited")
	} else {
		appendFlag("--rate", strconv.FormatInt(options.rateBytes, 10))
	}
	if options.allowMissingTCState {
		args = append(args, "--allow-missing-tc-state")
	}
	if options.skipPrivilegeCheck && os.Getenv("RAYLIMIT_SKIP_PRIVILEGE_CHECK") == "" {
		args = append(args, "--skip-privilege-check")
	}
	return Rule{Args: args}
}

// RuleStore keeps the rules in one JSON file.
type RuleStore struct {
	path string
}

// ErrRuleStoreCorrupt means the rules file exists but could not be read.
// It is reported rather than treated as "no rules": starting from empty
// would take every limit away on the next pass.
var ErrRuleStoreCorrupt = errors.New("rules file is corrupt")

// DefaultRuleStorePath is where the daemon's rules live.
func DefaultRuleStorePath() string {
	if dir := strings.TrimSpace(os.Getenv("RAYLIMIT_STATE_DIR")); dir != "" {
		return filepath.Join(dir, "rules.json")
	}
	if dir := strings.TrimSpace(os.Getenv("RAYLIMIT_RULES_FILE")); dir != "" {
		return dir
	}
	return "/var/lib/raylimit/rules.json"
}

// OpenRuleStore opens the store at path. A missing file is an empty store;
// the file is created on the first change, so nothing is written for a
// store that never gets a rule.
func OpenRuleStore(path string) (*RuleStore, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("rules file path is required")
	}
	store := &RuleStore{path: path}
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return store, nil
		}
		return nil, err
	}
	rules, err := store.read()
	if err != nil {
		return nil, err
	}
	_ = rules
	return store, nil
}

type ruleFile struct {
	Version int    `json:"version"`
	Rules   []Rule `json:"rules"`
}

const ruleFileVersion = 1

func (s *RuleStore) read() ([]Rule, error) {
	body, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var file ruleFile
	if err := json.Unmarshal(body, &file); err != nil {
		return nil, fmt.Errorf("%w: %s: %v", ErrRuleStoreCorrupt, s.path, err)
	}
	if file.Version != ruleFileVersion {
		return nil, fmt.Errorf("%w: %s: unsupported version %d", ErrRuleStoreCorrupt, s.path, file.Version)
	}
	for _, rule := range file.Rules {
		if err := rule.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %s holds an invalid rule %q: %v", ErrRuleStoreCorrupt, s.path, rule.String(), err)
		}
	}
	return file.Rules, nil
}

// List returns the stored rules, in the order they were added.
func (s *RuleStore) List() ([]Rule, error) {
	return s.read()
}

// Add stores the rule. Adding a rule that is already there changes nothing.
func (s *RuleStore) Add(rule Rule) error {
	if err := rule.Validate(); err != nil {
		return err
	}
	rules, err := s.read()
	if err != nil {
		return err
	}
	for _, existing := range rules {
		if existing.Key() == rule.Key() {
			return nil
		}
	}
	return s.write(append(rules, rule))
}

// Remove takes the rule away. Removing one that is not there is not an
// error: the goal is that it is gone.
func (s *RuleStore) Remove(rule Rule) error {
	rules, err := s.read()
	if err != nil {
		return err
	}
	key := rule.Key()
	kept := make([]Rule, 0, len(rules))
	for _, existing := range rules {
		if existing.Key() != key {
			kept = append(kept, existing)
		}
	}
	return s.write(kept)
}

// write replaces the file atomically: the new content goes to a temp file in
// the same directory, which is then renamed over the old one. A crash
// mid-write leaves either the old rules or the new ones, never a half file.
func (s *RuleStore) write(rules []Rule) error {
	body, err := json.MarshalIndent(ruleFile{Version: ruleFileVersion, Rules: rules}, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(s.path)+".*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(body); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return err
	}
	return nil
}
