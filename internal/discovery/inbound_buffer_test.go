package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The advice must only call an inbound capped when the option will really take
// effect. The shapes marked "in force" were measured on a real Xray; the
// others are accepted by its config validation and then never applied.
func TestInboundNotsentLowatOnlyCountsWhatXrayApplies(t *testing.T) {
	cases := []struct {
		name    string
		entry   string
		inForce bool
		value   int64
	}{
		{"measured shape", `{"system":"linux","network":"tcp","level":"6","opt":"25","value":"32768","type":"int"}`, true, 32768},
		{"system capitalised: Xray skips it", `{"system":"Linux","network":"tcp","level":"6","opt":"25","value":"131072","type":"int"}`, false, 0},
		{"padded fields: Xray skips them", `{"system":" linux ","network":"tcp","level":" 6","opt":"25 ","value":"131072","type":"int"}`, false, 0},
		{"constant names decode to 0 and never apply", `{"system":"linux","network":"tcp","level":"IPPROTO_TCP","opt":"TCP_NOTSENT_LOWAT","value":"32768","type":"int"}`, false, 0},
		{"no network: does not bind to the tcp socket", `{"system":"linux","level":"6","opt":"25","value":"32768","type":"int"}`, false, 0},
		{"another system", `{"system":"darwin","network":"tcp","level":"6","opt":"25","value":"32768","type":"int"}`, false, 0},
		{"another option (SO_SNDBUF throttles, it is not this cap)", `{"system":"linux","network":"tcp","level":"1","opt":"7","value":"65536","type":"int"}`, false, 0},
		{"zero value", `{"system":"linux","network":"tcp","level":"6","opt":"25","value":"0","type":"int"}`, false, 0},
	}
	for _, tc := range cases {
		var entry xrayCustomSockopt
		if err := json.Unmarshal([]byte(tc.entry), &entry); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		value, ok := isInboundNotsentLowat(entry)
		if ok != tc.inForce || value != tc.value {
			t.Errorf("%s: got in-force=%v value=%d, want %v %d", tc.name, ok, value, tc.inForce, tc.value)
		}
	}
}

func TestBufferAdviceForInbound(t *testing.T) {
	tag := "in-10m"
	capped := &xrayInboundEntry{Tag: tag, StreamSettings: &xrayStreamConfig{SocketSettings: &xraySocketConfig{
		CustomSockopt: []xrayCustomSockopt{{System: "linux", Network: "tcp", Level: "6", Opt: "25", Value: "65536", Type: "int"}},
	}}}
	if advice := bufferAdviceForInbound(tag, capped); advice.State != InboundBufferCapped || advice.NotsentLowat != 65536 || advice.Snippet != "" {
		t.Fatalf("capped inbound: %#v", advice)
	}

	uncapped := &xrayInboundEntry{Tag: tag, StreamSettings: &xrayStreamConfig{SocketSettings: &xraySocketConfig{Mark: 100}}}
	advice := bufferAdviceForInbound(tag, uncapped)
	if advice.State != InboundBufferUncapped || advice.Snippet != InboundBufferSnippet {
		t.Fatalf("uncapped inbound must carry the snippet: %#v", advice)
	}

	// An option spelled with names looks present in the file but is not in
	// force; the advice must still say uncapped and hand out the snippet.
	named := &xrayInboundEntry{Tag: tag, StreamSettings: &xrayStreamConfig{SocketSettings: &xraySocketConfig{
		CustomSockopt: []xrayCustomSockopt{{System: "linux", Network: "tcp", Level: "IPPROTO_TCP", Opt: "TCP_NOTSENT_LOWAT", Value: "32768", Type: "int"}},
	}}}
	if advice := bufferAdviceForInbound(tag, named); advice.State != InboundBufferUncapped {
		t.Fatalf("a named option is not in force and must read as uncapped: %#v", advice)
	}

	if advice := bufferAdviceForInbound(tag, nil); advice.State != InboundBufferNotInspected {
		t.Fatalf("missing inbound: %#v", advice)
	}
}

// The snippet RayLimit hands out must be the shape it counts as in force, or
// following the advice would leave the inbound reported as uncapped.
func TestInboundBufferSnippetIsTheShapeThatCountsAsCapped(t *testing.T) {
	var snippet struct {
		Sockopt struct {
			CustomSockopt []xrayCustomSockopt `json:"customSockopt"`
		} `json:"sockopt"`
	}
	if err := json.Unmarshal([]byte(InboundBufferSnippet), &snippet); err != nil {
		t.Fatalf("snippet is not valid JSON: %v", err)
	}
	inbound := &xrayInboundEntry{StreamSettings: &xrayStreamConfig{SocketSettings: &xraySocketConfig{CustomSockopt: snippet.Sockopt.CustomSockopt}}}
	advice := bufferAdviceForInbound("x", inbound)
	if advice.State != InboundBufferCapped || advice.NotsentLowat != RecommendedNotsentLowat {
		t.Fatalf("the snippet must be exactly what counts as capped: %#v", advice)
	}
}

// Reading a real config must surface the per-inbound cap: two inbounds in one
// document, one capped and one not.
func TestXrayConfigDocumentCarriesPerInboundCustomSockopt(t *testing.T) {
	document := `{
	  "inbounds": [
	    {"tag":"a","port":1,"streamSettings":{"sockopt":{"mark":100,"customSockopt":[{"system":"linux","network":"tcp","level":"6","opt":"25","value":"32768","type":"int"}]}}},
	    {"tag":"b","port":2,"streamSettings":{"sockopt":{"mark":100}}}
	  ]
	}`
	var cfg xrayConfigDocument
	if err := json.Unmarshal([]byte(document), &cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Inbounds) != 2 {
		t.Fatalf("inbounds: %d", len(cfg.Inbounds))
	}
	if advice := bufferAdviceForInbound("a", &cfg.Inbounds[0]); advice.State != InboundBufferCapped {
		t.Fatalf("inbound a: %#v", advice)
	}
	if advice := bufferAdviceForInbound("b", &cfg.Inbounds[1]); advice.State != InboundBufferUncapped {
		t.Fatalf("inbound b: %#v", advice)
	}
	// The mark next to the cap must still be read; --ip all depends on it.
	if cfg.Inbounds[0].StreamSettings.SocketSettings.Mark != 100 {
		t.Fatalf("mark next to the custom option was lost: %d", cfg.Inbounds[0].StreamSettings.SocketSettings.Mark)
	}
}

func writeBufferConfig(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

const bufferCappedInbound = `{"tag":"in-10m","port":443,"streamSettings":{"sockopt":{"mark":100,"customSockopt":[{"system":"linux","network":"tcp","level":"6","opt":"25","value":"32768","type":"int"}]}}}`

func bufferTarget(paths ...string) RuntimeTarget {
	return RuntimeTarget{Source: DiscoverySourceHostProcess, HostProcess: &HostProcessCandidate{ConfigPaths: paths}}
}

// A config that is one file, a directory of files, or split across several
// files must all be read: panels differ in how they lay it out.
func TestInboundBufferAdviserReadsTheRuntimeConfig(t *testing.T) {
	dir := t.TempDir()
	writeBufferConfig(t, dir, map[string]string{
		"single.json":       `{"inbounds":[` + bufferCappedInbound + `]}`,
		"split/api.json":    `{"inbounds":[{"tag":"api","port":1}]}`,
		"split/users.json":  `{"inbounds":[` + bufferCappedInbound + `]}`,
		"split/broken.json": `{"inbounds":[{"tag":"in-1m","port":8443}]`,
	})
	cappedTarget := func(paths ...string) RuntimeTarget { return bufferTarget(paths...) }

	adviser := NewInboundBufferAdviser()
	ctx := context.Background()

	advice, err := adviser.Advise(ctx, cappedTarget(filepath.Join(dir, "single.json")), "in-10m", BufferDirectionDownload)
	if err != nil || advice.State != InboundBufferCapped || advice.NotsentLowat != 32768 {
		t.Fatalf("single file: %#v, %v", advice, err)
	}

	// A directory is walked: split/users.json holds the tag, split/api.json
	// does not.
	advice, err = adviser.Advise(ctx, cappedTarget(filepath.Join(dir, "split")), "in-10m", BufferDirectionDownload)
	if err != nil || advice.State != InboundBufferCapped {
		t.Fatalf("directory: %#v, %v", advice, err)
	}

	// in-1m is only in split/broken.json, which does not parse. Whether it
	// caps queued data is unknown, and the advice must not guess.
	advice, err = adviser.Advise(ctx, cappedTarget(filepath.Join(dir, "split")), "in-1m", BufferDirectionDownload)
	if err != nil || advice.State != InboundBufferNotInspected {
		t.Fatalf("tag seen only where the config is unreadable: %#v, %v", advice, err)
	}

	// An uncapped inbound in a cleanly read file gets the snippet.
	writeBufferConfig(t, dir, map[string]string{
		"plain.json": `{"inbounds":[{"tag":"in-1m","port":8443,"streamSettings":{"sockopt":{"mark":100}}}]}`,
	})
	advice, err = adviser.Advise(ctx, cappedTarget(filepath.Join(dir, "plain.json")), "in-1m", BufferDirectionDownload)
	if err != nil || advice.State != InboundBufferUncapped || advice.Snippet != InboundBufferSnippet {
		t.Fatalf("uncapped: %#v, %v", advice, err)
	}

	// A tag nobody defines is not inspected, not uncapped.
	advice, err = adviser.Advise(ctx, cappedTarget(filepath.Join(dir, "plain.json")), "no-such-tag", BufferDirectionDownload)
	if err != nil || advice.State != InboundBufferNotInspected {
		t.Fatalf("missing tag: %#v, %v", advice, err)
	}
}

func TestInboundBufferAdviserWhenTheConfigCannotBeRead(t *testing.T) {
	adviser := NewInboundBufferAdviser()
	ctx := context.Background()

	// No config path at all: the runtime was found but nothing says where
	// its config is. This is what a container without a mounted config
	// looks like.
	advice, err := adviser.Advise(ctx, bufferTarget(), "in-10m", BufferDirectionDownload)
	if err != nil || advice.State != InboundBufferNotInspected || !strings.Contains(advice.Reason, "no Xray config path") {
		t.Fatalf("no config path: %#v, %v", advice, err)
	}

	// A path that does not exist.
	advice, err = adviser.Advise(ctx, bufferTarget(filepath.Join(t.TempDir(), "gone.json")), "in-10m", BufferDirectionDownload)
	if err != nil || advice.State != InboundBufferNotInspected {
		t.Fatalf("missing file: %#v, %v", advice, err)
	}

	if _, err := adviser.Advise(ctx, bufferTarget("x.json"), "  ", BufferDirectionDownload); err == nil {
		t.Fatal("an empty tag must be rejected")
	}
}

// The advice must never report an inbound as uncapped when its config was not
// actually read: that would send the operator after a snippet it cannot place.
func TestInboundBufferAdviserNeverGuessesUncapped(t *testing.T) {
	adviser := NewInboundBufferAdviser()
	// Every read fails, as for a config inside a container that is not mounted.
	adviser.readFile = func(string) ([]byte, error) { return nil, errors.New("permission denied") }
	adviser.statPath = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }

	advice, err := adviser.Advise(context.Background(), bufferTarget("/etc/xray/config.json"), "in-10m", BufferDirectionDownload)
	if err != nil || advice.State != InboundBufferNotInspected || advice.Snippet != "" {
		t.Fatalf("unreadable config: %#v, %v", advice, err)
	}
}

// An upload leaves Xray on the outbound socket, and the inbound's cap never
// reaches that socket: measured on a real Xray, an upload with the cap on
// the inbound alone still holds 2.5 MB toward the origin. So for upload the
// inbound alone is not enough, and the advice must say so and name the
// outbound.
func TestInboundBufferAdviceForUploadNeedsTheOutboundToo(t *testing.T) {
	const cap = `{"tag":"in","port":443,"streamSettings":{"sockopt":{"customSockopt":[{"system":"linux","network":"tcp","level":"6","opt":"25","value":"32768","type":"int"}]}}}`
	const plainOut = `{"tag":"direct","protocol":"freedom"}`
	const cappedOut = `{"tag":"direct","protocol":"freedom","streamSettings":{"sockopt":{"customSockopt":[{"system":"linux","network":"tcp","level":"6","opt":"25","value":"32768","type":"int"}]}}}`

	dir := t.TempDir()
	writeBufferConfig(t, dir, map[string]string{
		"inonly.json": `{"inbounds":[` + cap + `],"outbounds":[` + plainOut + `]}`,
		"both.json":   `{"inbounds":[` + cap + `],"outbounds":[` + cappedOut + `]}`,
		"mixed.json":  `{"inbounds":[` + cap + `],"outbounds":[` + cappedOut + `,` + plainOut + `]}`,
		"noout.json":  `{"inbounds":[` + cap + `]}`,
	})
	adviser := NewInboundBufferAdviser()
	ctx := context.Background()

	// Download: the inbound's own cap is what matters, and it is there.
	if advice, _ := adviser.Advise(ctx, bufferTarget(filepath.Join(dir, "inonly.json")), "in", BufferDirectionDownload); advice.State != InboundBufferCapped {
		t.Fatalf("download, cap on inbound: %#v", advice)
	}

	// Upload: the same config leaves the origin-facing queue unbounded, and
	// the advice must name the outbound that lacks the cap.
	inonly, err := adviser.Advise(ctx, bufferTarget(filepath.Join(dir, "inonly.json")), "in", BufferDirectionUpload)
	if err != nil || inonly.State != InboundBufferUncapped || inonly.OutboundTag != "direct" || inonly.OutboundSnippet != OutboundBufferSnippet {
		t.Fatalf("upload, cap on inbound only: %#v, %v", inonly, err)
	}
	if inonly.Snippet != "" {
		t.Fatalf("the inbound already carries its cap, so it must not be told to add one: %#v", inonly)
	}

	// With the cap on both, upload is bounded. With one outbound uncapped it
	// is not: traffic may leave through it. With no outbound at all there is
	// nothing to read, so it is unknown.
	for _, tc := range []struct {
		file  string
		state InboundBufferState
	}{
		{"both.json", InboundBufferCapped},
		{"mixed.json", InboundBufferUncapped},
		{"noout.json", InboundBufferNotInspected},
	} {
		got, err := adviser.Advise(ctx, bufferTarget(filepath.Join(dir, tc.file)), "in", BufferDirectionUpload)
		if err != nil {
			t.Fatalf("%s: %v", tc.file, err)
		}
		if got.State != tc.state {
			t.Errorf("%s: upload state %q (%s), want %q", tc.file, got.State, got.Reason, tc.state)
		}
	}

	if _, err := adviser.Advise(ctx, bufferTarget(filepath.Join(dir, "both.json")), "in", BufferDirection("sideways")); err == nil {
		t.Fatal("an unknown direction must be rejected")
	}
}
