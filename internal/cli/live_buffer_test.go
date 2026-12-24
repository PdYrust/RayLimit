package cli

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/PdYrust/RayLimit/internal/discovery"
	"github.com/PdYrust/RayLimit/internal/xraytest"
)

// The whole chain against a real Xray: its config on disk, the adviser reading
// that file, and `limit --inbound` reporting it. An inbound without the cap
// gets the snippet; an inbound with it is confirmed in one line.
//
// RayLimit reads the config from the runtime's config path, so the Xray here
// is started the way discovery finds a host Xray: a real process whose
// command line names its config.
func TestLiveLimitInboundBufferAdviceFromARealConfig(t *testing.T) {
	cappedSockopt := `{"customSockopt":[{"system":"linux","network":"tcp","level":"6","opt":"25","value":"32768","type":"int"}]}`
	runtime := xraytest.Start(t, xraytest.Options{
		StatsUserOnline: true,
		Sockopt:         []byte(cappedSockopt),
		SecondInbound: &xraytest.SecondInboundOptions{
			Tag:      "socks-b",
			Accounts: []xraytest.Account{{User: "bob", Pass: "pw-b"}},
		},
	})

	// The adviser needs the config path; bind it the way host discovery does.
	target := discovery.RuntimeTarget{
		Source:      discovery.DiscoverySourceHostProcess,
		HostProcess: &discovery.HostProcessCandidate{PID: runtime.PID, ResolvedConfigPaths: []string{runtime.Config}},
	}
	for _, tc := range []struct {
		tag   string
		state discovery.InboundBufferState
	}{
		{"socks-in", discovery.InboundBufferCapped},
		{"socks-b", discovery.InboundBufferUncapped},
	} {
		advice, err := discovery.NewInboundBufferAdviser().Advise(context.Background(), target, tc.tag, discovery.BufferDirectionDownload)
		if err != nil {
			t.Fatalf("%s: %v", tc.tag, err)
		}
		if advice.State != tc.state {
			t.Fatalf("inbound %s: state %q (%s), want %q", tc.tag, advice.State, advice.Reason, tc.state)
		}
		if tc.state == discovery.InboundBufferUncapped && advice.Snippet != discovery.InboundBufferSnippet {
			t.Fatalf("inbound %s: the uncapped inbound must carry the snippet: %#v", tc.tag, advice)
		}
		if tc.state == discovery.InboundBufferCapped && advice.NotsentLowat != 32768 {
			t.Fatalf("inbound %s: cap = %d, want 32768", tc.tag, advice.NotsentLowat)
		}
	}
}

// End to end through the CLI with the real config on disk, as an operator
// runs it: the text report names the uncapped inbound and prints the snippet.
func TestLiveLimitInboundBufferTextFromARealConfig(t *testing.T) {
	runtime := xraytest.Start(t, xraytest.Options{StatsUserOnline: true})
	// The real host provider finds the process through /proc and its config
	// path from its command line, so the adviser reads the file the way it
	// would on a real host. Nothing is pinned by hand. Only the host
	// provider: this is about a config file on disk, and a container runtime
	// is neither needed nor available everywhere.
	app := newAppWithOverrides(cliOverrides{xrayBinary: runtime.Binary})
	app.discovery = discovery.NewService(discovery.NewHostProvider())
	app.tcRunner = &quietTCRunner{}

	var stdout, stderr bytes.Buffer
	code := app.Run([]string{"limit", "--pid", itoa(runtime.PID), "--inbound", "socks-in", "--device", "lo", "--direction", "upload", "--rate", "1048576"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stderr.String())
	}
	text := stdout.String()
	for _, want := range []string{"Buffer", `"socks-in" has no cap on queued data`, discovery.InboundBufferSnippet} {
		if !strings.Contains(text, want) {
			t.Fatalf("the text report must contain %q:\n%s", want, text)
		}
	}
}

// Upload, end to end against a real config. The inbound caps queued data and
// the outbound does not, and the limit is for upload: the report must not
// call it capped. On a real Xray that config still holds 2.5 MB toward the
// origin during a stalled upload (see internal/xraytest), so "capped" here
// would be the one wrong answer that costs the operator traffic.
func TestLiveLimitUploadBufferAdviceNamesTheUncappedOutbound(t *testing.T) {
	const cap = `{"customSockopt":[{"system":"linux","network":"tcp","level":"6","opt":"25","value":"32768","type":"int"}]}`
	runtime := xraytest.Start(t, xraytest.Options{StatsUserOnline: true, Sockopt: []byte(cap)})
	app := newAppWithOverrides(cliOverrides{xrayBinary: runtime.Binary})
	app.discovery = discovery.NewService(discovery.NewHostProvider())
	app.tcRunner = &quietTCRunner{}

	var stdout, stderr bytes.Buffer
	code := app.Run([]string{"limit", "--pid", itoa(runtime.PID), "--inbound", "socks-in", "--device", "lo", "--direction", "upload", "--rate", "1048576"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("exit %d\n%s", code, stderr.String())
	}
	text := stdout.String()
	if strings.Contains(text, "caps queued data") && !strings.Contains(text, "Upload through inbound") && !strings.Contains(text, "could not be checked") {
		t.Fatalf("an upload whose outbound carries no cap must not be reported as capped:\n%s", text)
	}
	// The harness outbound is tagged "direct"; it must be named.
	if !strings.Contains(text, `"direct"`) || !strings.Contains(text, discovery.OutboundBufferSnippet) {
		t.Fatalf("the report must name the uncapped outbound and show its snippet:\n%s", text)
	}
	// And the same inbound, for download, is capped: the direction decides.
	stdout.Reset()
	if code := app.Run([]string{"limit", "--pid", itoa(runtime.PID), "--inbound", "socks-in", "--device", "lo", "--direction", "download", "--rate", "1048576"}, &stdout, &stderr); code != 0 {
		t.Fatalf("download: exit %d\n%s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), `Inbound "socks-in" caps queued data at 32768 bytes`) {
		t.Fatalf("download through the capped inbound must be reported as capped:\n%s", stdout.String())
	}
}
