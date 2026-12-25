package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/PdYrust/RayLimit/internal/buildinfo"
)

// newDaemonCommand is `raylimit daemon`: keep the limits the rules describe
// in place, forever.
//
// Without it a limit means "this was so once": a client who connects after
// the command is not limited, and a reboot takes every limit away. The daemon
// re-runs the stored rules on an interval, so they mean "this should be so".
func (a App) newDaemonCommand() command {
	cmd := command{
		name:        "daemon",
		summary:     "Keep the stored limits in place until stopped",
		category:    commandCategoryCore,
		usage:       buildinfo.BinaryName + " daemon [--interval 5s] [--once] [--rules <file>]",
		description: "Re-apply every stored rule on an interval, so clients who connect later are limited and limits survive a restart of Xray or the server. Rules are added by `limit --execute` and taken away by `limit --remove`.",
	}

	cmd.help = func(w io.Writer) {
		_, _ = fmt.Fprintf(w, "Usage:\n  %s\n\n%s\n\n", cmd.usage, cmd.description)
		_, _ = io.WriteString(w, "Options:\n")
		_, _ = io.WriteString(w, "  --interval <duration>   Time between passes (default 5s; env RAYLIMIT_DAEMON_INTERVAL)\n")
		_, _ = io.WriteString(w, "  --once                  Run a single pass and exit; prints what it did\n")
		_, _ = io.WriteString(w, "  --rules <file>          Rules file (default /var/lib/raylimit/rules.json; env RAYLIMIT_STATE_DIR or RAYLIMIT_RULES_FILE)\n\n")
		_, _ = io.WriteString(w, "What a pass does:\n")
		_, _ = io.WriteString(w, "  reads the rules, finds the Xray runtime, and runs each rule as if it were typed again.\n")
		_, _ = io.WriteString(w, "  A rule is skipped while no runtime, or more than one, is found: it never guesses.\n")
		_, _ = io.WriteString(w, "  A rule whose limit is already in place is left alone.\n\n")
		_, _ = io.WriteString(w, "Run it under a service manager so it starts at boot and is restarted if it exits.\n")
	}

	cmd.run = func(ctx context.Context, args []string, streams commandIO) int {
		return a.runDaemon(ctx, args, streams, cmd)
	}
	return cmd
}

func (a App) runDaemon(ctx context.Context, args []string, streams commandIO, cmd command) int {
	flags := flag.NewFlagSet(cmd.name, flag.ContinueOnError)
	flags.SetOutput(io.Discard)

	interval := flags.String("interval", "", "time between passes")
	once := flags.Bool("once", false, "run a single pass and exit")
	rulesPath := flags.String("rules", "", "rules file")

	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			writeCommandHelp(streams.stdout, cmd)
			return exitCodeSuccess
		}
		return writeCommandUsageError(streams.stderr, cmd, err.Error())
	}
	if flags.NArg() != 0 {
		return writeCommandUsageError(streams.stderr, cmd, "unexpected arguments: %v", flags.Args())
	}

	intervalValue, err := resolveDaemonInterval(*interval)
	if err != nil {
		return writeCommandUsageError(streams.stderr, cmd, "%v", err)
	}
	if a.rulesPath == "" {
		a = a.withRuleStore(DefaultRuleStorePath())
	}
	if strings.TrimSpace(*rulesPath) != "" {
		a = a.withRuleStore(*rulesPath)
	}

	d := newDaemon(a, intervalValue)
	// A failed or skipped rule is an error the operator needs in the journal;
	// a quiet pass is not logged at all.
	d.onReport = func(report daemonPassReport) {
		if report.hasTrouble() {
			streams.diag.Errorw(logPhaseExecution, "daemon pass could not keep every rule",
				intLogField("applied", report.Applied), intLogField("already_in_place", report.Kept), intLogField("released", report.Released),
				intLogField("skipped", report.Skipped), intLogField("failed", report.Failed))
			for _, entry := range report.Rules {
				if entry.Outcome == "failed" || entry.Outcome == "skipped" {
					streams.diag.Errorf(logPhaseExecution, "daemon %s: %s: %s", entry.Outcome, entry.Rule, entry.Detail)
				}
			}
			return
		}
		streams.diag.Infow(logPhaseExecution, "daemon pass",
			intLogField("applied", report.Applied), intLogField("already_in_place", report.Kept), intLogField("released", report.Released))
	}
	if *once {
		d.pass()
		_, _ = io.WriteString(streams.stdout, d.lastPass.String())
		if d.lastPass.Failed != 0 {
			return exitCodeFailure
		}
		return exitCodeSuccess
	}

	streams.diag.Infow(logPhaseExecution, "daemon started",
		stringLogField("interval", intervalValue.String()), stringLogField("rules", a.rulesPath))
	// Stop cleanly on SIGTERM and SIGINT, so a service manager's stop is
	// honoured and the loop does not run a pass while the system goes down.
	ctx, cancel := signal.NotifyContext(ctx, syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	d.Run(ctx)
	return exitCodeSuccess
}

// resolveDaemonInterval combines the flag and the environment into one
// interval, refusing anything that would spin.
func resolveDaemonInterval(flagValue string) (time.Duration, error) {
	value := strings.TrimSpace(flagValue)
	if value == "" {
		value = strings.TrimSpace(os.Getenv("RAYLIMIT_DAEMON_INTERVAL"))
	}
	if value == "" {
		return DefaultDaemonInterval, nil
	}
	d, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("invalid --interval %q: %v", value, err)
	}
	if d < 500*time.Millisecond {
		return 0, fmt.Errorf("--interval must be at least 500ms, got %v", d)
	}
	return d, nil
}
