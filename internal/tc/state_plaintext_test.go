package tc

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestParseSnapshotParsesJSONOutputRegression(t *testing.T) {
	snapshot, err := ParseSnapshot("eth0", []Result{
		{Step: "show-qdisc", Stdout: `[{"kind":"htb","handle":"1:"}]`},
		{Step: "show-class", Stdout: `[{"kind":"htb","classid":"1:2a","parent":"1:","options":{"rate":"2048bps","ceil":"4096bps"}}]`},
		{Step: "show-filter", Stdout: `[{"kind":"u32","parent":"1:","protocol":"ip","pref":100,"options":{"flowid":"1:2a"}}]`},
	})
	if err != nil {
		t.Fatalf("expected JSON parsing to succeed, got %v", err)
	}
	if len(snapshot.QDiscs) != 1 || snapshot.QDiscs[0].Kind != "htb" {
		t.Fatalf("unexpected qdiscs: %#v", snapshot.QDiscs)
	}
	if len(snapshot.Classes) != 1 || snapshot.Classes[0].RateBytesPerSecond != 2048 || snapshot.Classes[0].CeilBytesPerSecond != 4096 {
		t.Fatalf("unexpected classes: %#v", snapshot.Classes)
	}
	if len(snapshot.Filters) != 1 || snapshot.Filters[0].Preference != 100 || snapshot.Filters[0].FlowID != "1:2a" {
		t.Fatalf("unexpected filters: %#v", snapshot.Filters)
	}
}

func TestParseSnapshotParsesPlainTextQDisc(t *testing.T) {
	snapshot, err := ParseSnapshot("eth0", []Result{
		{Step: "show-qdisc", Stdout: "qdisc htb 1: root refcnt 2 r2q 10 default 10 direct_packets_stat 0\n"},
	})
	if err != nil {
		t.Fatalf("expected plain-text qdisc parsing to succeed, got %v", err)
	}
	if len(snapshot.QDiscs) != 1 {
		t.Fatalf("expected one qdisc, got %#v", snapshot.QDiscs)
	}
	q := snapshot.QDiscs[0]
	if q.Kind != "htb" || q.Handle != "1:" || q.Parent != "root" {
		t.Fatalf("unexpected qdisc: %#v", q)
	}
}

func TestParseSnapshotParsesPlainTextClassRate(t *testing.T) {
	snapshot, err := ParseSnapshot("eth0", []Result{
		{Step: "show-class", Stdout: "class htb 1:1 root prio 0 rate 10Mbit ceil 10Mbit burst 1600b cburst 1600b\n"},
	})
	if err != nil {
		t.Fatalf("expected plain-text class parsing to succeed, got %v", err)
	}
	if len(snapshot.Classes) != 1 {
		t.Fatalf("expected one class, got %#v", snapshot.Classes)
	}
	c := snapshot.Classes[0]
	if c.Kind != "htb" || c.ClassID != "1:1" || c.Parent != "root" {
		t.Fatalf("unexpected class identity: %#v", c)
	}
	if c.RateBytesPerSecond != 1_250_000 || c.CeilBytesPerSecond != 1_250_000 {
		t.Fatalf("expected 10Mbit to parse to 1,250,000 bytes/s, got %#v", c)
	}
}

func TestParseSnapshotParsesPlainTextFilter(t *testing.T) {
	snapshot, err := ParseSnapshot("eth0", []Result{
		{Step: "show-filter", Stdout: "filter parent 1: protocol ip pref 100 u32 chain 0 fh 800::800 order 1 key ht 800 bkt 0 flowid 1:1\n  match 0a000000/ff000000 at 12\n"},
	})
	if err != nil {
		t.Fatalf("expected plain-text filter parsing to succeed, got %v", err)
	}
	if len(snapshot.Filters) != 1 {
		t.Fatalf("expected one filter, got %#v", snapshot.Filters)
	}
	f := snapshot.Filters[0]
	if f.Kind != "u32" || f.Parent != "1:" || f.Protocol != "ip" {
		t.Fatalf("unexpected filter identity: %#v", f)
	}
	if f.Preference != 100 || f.Handle != "800::800" || f.FlowID != "1:1" {
		t.Fatalf("unexpected filter fields: %#v", f)
	}
}

func TestParseSnapshotEmptyOutputYieldsEmptySnapshot(t *testing.T) {
	snapshot, err := ParseSnapshot("eth0", []Result{
		{Step: "show-qdisc", Stdout: ""},
		{Step: "show-class", Stdout: "   \n"},
		{Step: "show-filter", Stdout: ""},
	})
	if err != nil {
		t.Fatalf("expected empty output to yield an empty snapshot, got %v", err)
	}
	if len(snapshot.QDiscs) != 0 || len(snapshot.Classes) != 0 || len(snapshot.Filters) != 0 {
		t.Fatalf("expected an empty snapshot, got %#v", snapshot)
	}
}

func TestParseSnapshotMalformedOutputReturnsTypedError(t *testing.T) {
	_, err := ParseSnapshot("eth0", []Result{
		{Step: "show-class", Stdout: "garbage not tc output\n"},
	})
	if err == nil {
		t.Fatal("expected malformed output to fail parsing")
	}

	var parseErr *TCStateParseError
	if !errors.As(err, &parseErr) {
		t.Fatalf("expected a *TCStateParseError, got %T: %v", err, err)
	}
	if parseErr.Object != "class" {
		t.Fatalf("expected the class object to be named, got %#v", parseErr)
	}
}

func TestParseSnapshotMalformedJSONReturnsTypedError(t *testing.T) {
	_, err := ParseSnapshot("eth0", []Result{
		{Step: "show-class", Stdout: `[{"kind":"htb"`},
	})
	if err == nil {
		t.Fatal("expected malformed JSON to fail parsing")
	}
	var parseErr *TCStateParseError
	if !errors.As(err, &parseErr) {
		t.Fatalf("expected a *TCStateParseError for malformed JSON, got %T: %v", err, err)
	}
}

type countingProbeRunner struct {
	stdout string
	calls  int
}

func (r *countingProbeRunner) Run(_ context.Context, _ Command) (Result, error) {
	r.calls++
	return Result{Stdout: r.stdout}, nil
}

func TestTCJSONCapabilityCachesProbeResult(t *testing.T) {
	runner := &countingProbeRunner{stdout: "[]"}
	var capability tcJSONCapability

	if !capability.Supported(context.Background(), runner, "") {
		t.Fatal("expected JSON support to be detected from a JSON probe response")
	}
	if !capability.Supported(context.Background(), runner, "") {
		t.Fatal("expected the cached capability to remain true")
	}
	if runner.calls != 1 {
		t.Fatalf("expected the probe to run exactly once, got %d", runner.calls)
	}
}

func TestTCJSONCapabilityDetectsPlainTextRuntime(t *testing.T) {
	runner := &countingProbeRunner{stdout: "qdisc noqueue 0: root refcnt 2"}
	var capability tcJSONCapability

	if capability.Supported(context.Background(), runner, "") {
		t.Fatal("expected a plain-text probe response to report no JSON support")
	}
}

// iproute2 5.15 (Ubuntu 22.04) emits "JSON" for u32 filters whose options
// object is not valid JSON: keys and values inside "options" are unquoted.
// RayLimit's first byte check classifies it as JSON, so without a fallback
// every remove and re-apply failed with a parse error on those systems. These
// are the exact bytes tc printed for a RayLimit-shaped device.
const iproute2_515_FilterJSON = `[{"parent":"1:","protocol":"ip","pref":19647,"kind":"u32","chain":0},{"parent":"1:","protocol":"ip","pref":19647,"kind":"u32","chain":0,"options":{fh 800: ht divisor 1 }},{"parent":"1:","protocol":"ip","pref":19647,"kind":"u32","chain":0,"options":{fh 800::800
  match 7f000002/ffffffff at 16}}]`

const iproute2_515_FilterText = `filter parent 1: protocol ip pref 19647 u32 chain 0
filter parent 1: protocol ip pref 19647 u32 chain 0 fh 800: ht divisor 1
filter parent 1: protocol ip pref 19647 u32 chain 0 fh 800::800 order 2048 key ht 800 bkt 0 flowid 1:94c8 not_in_hw
  match 7f000002/ffffffff at 16
`

// iproute2TextRunner models tc on iproute2 5.15: -j yields the broken JSON
// above for filters and plain text for classes; without -j it yields text.
type iproute2TextRunner struct {
	plain map[string]string
	json  map[string]string
	calls []string
}

func (r *iproute2TextRunner) Run(_ context.Context, command Command) (Result, error) {
	joined := strings.Join(command.Args, " ")
	r.calls = append(r.calls, joined)
	object := "qdisc"
	for _, candidate := range []string{"qdisc", "class", "filter"} {
		if strings.Contains(joined, candidate) {
			object = candidate
		}
	}
	// Real tc 5.15 prints classes as plain text even with -j; only filters
	// get the pseudo-JSON treatment.
	if strings.HasPrefix(joined, "-j ") && object != "class" {
		if out, ok := r.json[object]; ok {
			return Result{Stdout: out}, nil
		}
		return Result{}, errors.New("unexpected -j call: " + joined)
	}
	if out, ok := r.plain[object]; ok {
		return Result{Stdout: out}, nil
	}
	return Result{}, errors.New("unexpected call: " + joined)
}

// Every remove and re-apply inspects tc state first. On iproute2 5.15 that
// inspection used to fail outright, so limits could be applied but never
// removed. The Inspector must retry the filter read in plain text instead.
func TestInspectRetriesPlainTextWhenFilterJSONIsNotValid(t *testing.T) {
	runner := &iproute2TextRunner{
		json: map[string]string{
			"qdisc":  `[{"kind":"htb","handle":"1:","root":true,"refcnt":2,"options":{"r2q":10,"default":"0"}}]`,
			"filter": iproute2_515_FilterJSON,
		},
		plain: map[string]string{
			"qdisc":  `qdisc htb 1: root refcnt 2 r2q 10 default 0 direct_packets_stat 0 direct_qlen 1000`,
			"class":  `class htb 1:94c8 root prio 0 rate 8388Kbit ceil 8388Kbit burst 1600b cburst 1600b`,
			"filter": iproute2_515_FilterText,
		},
	}

	snapshot, _, err := Inspector{Runner: runner}.Inspect(context.Background(), InspectRequest{Device: "lo"})
	if err != nil {
		t.Fatalf("expected inspection to succeed against iproute2 5.15, got %v", err)
	}
	if len(snapshot.QDiscs) != 1 || snapshot.QDiscs[0].Kind != "htb" || snapshot.QDiscs[0].Handle != "1:" {
		t.Fatalf("unexpected qdiscs: %#v", snapshot.QDiscs)
	}
	if len(snapshot.Classes) != 1 || snapshot.Classes[0].ClassID != "1:94c8" {
		t.Fatalf("unexpected classes: %#v", snapshot.Classes)
	}
	var classified *FilterState
	for i := range snapshot.Filters {
		if snapshot.Filters[i].FlowID != "" {
			classified = &snapshot.Filters[i]
		}
	}
	if classified == nil || classified.Kind != "u32" || classified.Parent != "1:" || classified.Protocol != "ip" || classified.Preference != 19647 || classified.Handle != "800::800" || classified.FlowID != "1:94c8" {
		t.Fatalf("unexpected filters: %#v", snapshot.Filters)
	}
	// The valid qdisc JSON must not have been re-read; only the filter was.
	retried := 0
	for _, call := range runner.calls {
		if call == "filter show dev lo" {
			retried++
		}
	}
	if retried != 1 {
		t.Fatalf("expected exactly one plain-text filter re-read, calls: %q", runner.calls)
	}
}

// Output that is valid JSON is read once, and output that is not JSON at all
// is parsed as text straight away; neither triggers a second tc call.
func TestInspectDoesNotRetryWhenJSONIsValidOrAbsent(t *testing.T) {
	// qdisc JSON is valid, classes print as text even with -j, and an
	// unfiltered device yields an empty (and valid) filter array.
	runner := &iproute2TextRunner{
		json: map[string]string{
			"qdisc":  `[{"kind":"htb","handle":"1:","root":true}]`,
			"filter": `[]`,
		},
		plain: map[string]string{"class": ""},
	}
	if _, _, err := (Inspector{Runner: runner}).Inspect(context.Background(), InspectRequest{Device: "lo"}); err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if len(runner.calls) != 3 {
		t.Fatalf("expected three reads and no retry, calls: %q", runner.calls)
	}
}

// The retry is an escape hatch for tc's own broken output, not a licence to
// accept anything: text that is not tc output is still an error.
func TestParseFilterStatesStillRejectsGarbage(t *testing.T) {
	for _, stdout := range []string{"garbage not tc output\n", `[{"kind":"u32"`} {
		_, err := parseFilterStates(stdout)
		if err == nil {
			t.Fatalf("expected %q to be rejected", stdout)
		}
		var parseErr *TCStateParseError
		if !errors.As(err, &parseErr) {
			t.Fatalf("expected a *TCStateParseError for %q, got %T: %v", stdout, err, err)
		}
	}
}

// tc -j marks the root qdisc with the boolean "root": true. The parser used
// to look for a "root" string and never found it, so the root qdisc parsed
// with an empty parent and nothing that depends on recognising it worked:
// the executor could not skip an already-installed root, so a second limit on
// the same device failed with "Exclusivity flag on".
func TestParseSnapshotRecognisesRootQDiscFromJSON(t *testing.T) {
	// Exact bytes tc -j prints for a RayLimit root on lo.
	snapshot, err := ParseSnapshot("lo", []Result{
		{Step: "show-qdisc", Stdout: `[{"kind":"htb","handle":"1:","root":true,"refcnt":2,"options":{"r2q":10,"default":"0","direct_packets_stat":0,"direct_qlen":1000}}]`},
		{Step: "show-class", Stdout: `[]`},
		{Step: "show-filter", Stdout: `[]`},
	})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(snapshot.QDiscs) != 1 || snapshot.QDiscs[0].Parent != "root" {
		t.Fatalf("root qdisc must parse with parent %q, got %#v", "root", snapshot.QDiscs)
	}
	if !snapshotHasManagedRootQDisc(snapshot, "1:") {
		t.Fatalf("the htb root at 1: must be recognised as the managed root: %#v", snapshot.QDiscs)
	}
}

// A nested qdisc carries "parent" as a string and must keep it.
func TestParseSnapshotKeepsNestedQDiscParentFromJSON(t *testing.T) {
	snapshot, err := ParseSnapshot("eth0", []Result{
		{Step: "show-qdisc", Stdout: `[{"kind":"fq_codel","handle":"0:","parent":"1:","refcnt":2,"options":{}}]`},
		{Step: "show-class", Stdout: `[]`},
		{Step: "show-filter", Stdout: `[]`},
	})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(snapshot.QDiscs) != 1 || snapshot.QDiscs[0].Parent != "1:" {
		t.Fatalf("nested qdisc must keep parent %q, got %#v", "1:", snapshot.QDiscs)
	}
}
