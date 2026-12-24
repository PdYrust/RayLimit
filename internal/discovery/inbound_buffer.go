package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// InboundBufferAdvice reports whether one inbound carries a cap on queued,
// unsent TCP data, and if not, the exact config that adds one.
//
// Why: the server reaches the origin fast and the client is slow, so Xray
// pulls far more than the client has received. That data is queued in Xray's
// send socket and is lost when the client drops: traffic the operator paid
// for. TCP_NOTSENT_LOWAT bounds it per inbound, from Xray's own config, so it
// works with any panel and does not touch the rest of the server the way the
// kernel-wide tcp_wmem does.
//
// RayLimit never writes the Xray config: a panel rebuilds it from its
// database and would drop the change. It reads the config and shows the
// snippet to add, so the operator or the panel puts it where it survives.
type InboundBufferAdvice struct {
	// Tag is the inbound the advice is about.
	Tag string `json:"tag"`
	// State is one of InboundBufferCapped, InboundBufferUncapped,
	// InboundBufferUnknown or InboundBufferNotInspected.
	State InboundBufferState `json:"state"`
	// NotsentLowat is the cap in force when State is InboundBufferCapped.
	NotsentLowat int64 `json:"notsent_lowat,omitempty"`
	// Reason explains the state.
	Reason string `json:"reason,omitempty"`
	// Snippet is the streamSettings JSON that adds the cap, when the inbound
	// has none that is in force.
	Snippet string `json:"snippet,omitempty"`
}

// InboundBufferState is what was observed about one inbound's queued-data cap.
type InboundBufferState string

const (
	// InboundBufferCapped means a TCP_NOTSENT_LOWAT option that Xray will
	// actually apply was read on the inbound.
	InboundBufferCapped InboundBufferState = "capped"
	// InboundBufferUncapped means the inbound was read and has no such option
	// in force.
	InboundBufferUncapped InboundBufferState = "uncapped"
	// InboundBufferNotInspected means the config could not be read, or the
	// tag was not found in it.
	InboundBufferNotInspected InboundBufferState = "not_inspected"
)

// RecommendedNotsentLowat is the cap RayLimit suggests for an inbound. One
// value serves every speed: measured on a real Xray, 32K, 128K and 512K all
// leave the transfer time unchanged, because the option does not shrink the
// TCP window, while the data held for a stalled client drops from 2.5 MB to
// 24 KB. A larger value only brings the loss back.
const RecommendedNotsentLowat int64 = 32768

// InboundBufferSnippet is the streamSettings JSON that caps queued data on one
// inbound. Every field is a string and level/opt are numbers: Xray validates
// names such as "IPPROTO_TCP" as a correct config and then silently never
// applies the option, so a readable but wrong snippet is worse than none.
const InboundBufferSnippet = `{"sockopt":{"customSockopt":[{"system":"linux","network":"tcp","level":"6","opt":"25","value":"32768","type":"int"}]}}`

// xrayCustomSockopt is one entry of sockopt.customSockopt as Xray defines it.
// The fields are strings on the wire even when numeric.
type xrayCustomSockopt struct {
	System  string `json:"system"`
	Network string `json:"network"`
	Level   string `json:"level"`
	Opt     string `json:"opt"`
	Value   string `json:"value"`
	Type    string `json:"type"`
}

// isInboundNotsentLowat reports whether the entry is a TCP_NOTSENT_LOWAT
// option that will take effect, and its value. It mirrors the shape that was
// measured to bind on a real Xray: system "linux", network "tcp", level 6
// (IPPROTO_TCP) and option 25 (TCP_NOTSENT_LOWAT) as numbers. Anything else,
// including constant names, is not in force however it was spelled: Xray
// accepts such a config and then never applies the option.
func isInboundNotsentLowat(entry xrayCustomSockopt) (int64, bool) {
	// Exact match, no trimming or case folding: Xray compares system
	// verbatim against its own runtime name and skips anything else
	// ("system not match"); level and opt are parsed the same way.
	// Reading leniently would report an inbound as safe while Xray skips the
	// option, which is the one mistake this check must never make.
	if entry.System != "linux" || entry.Network != "tcp" {
		return 0, false
	}
	if entry.Level != "6" || entry.Opt != "25" {
		return 0, false
	}
	value, err := json.Number(entry.Value).Int64()
	if err != nil || value <= 0 {
		return 0, false
	}
	return value, true
}

// inboundNotsentLowat reads the cap in force on one inbound entry.
func inboundNotsentLowat(inbound xrayInboundEntry) (int64, bool) {
	if inbound.StreamSettings == nil || inbound.StreamSettings.SocketSettings == nil {
		return 0, false
	}
	for _, entry := range inbound.StreamSettings.SocketSettings.CustomSockopt {
		if value, ok := isInboundNotsentLowat(entry); ok {
			return value, true
		}
	}
	return 0, false
}

// bufferAdviceForInbound builds the advice for one parsed inbound. A nil
// inbound means the tag was not found.
func bufferAdviceForInbound(tag string, inbound *xrayInboundEntry) InboundBufferAdvice {
	if inbound == nil {
		return InboundBufferAdvice{
			Tag:    tag,
			State:  InboundBufferNotInspected,
			Reason: "the Xray config does not define an inbound with this tag",
		}
	}
	if value, capped := inboundNotsentLowat(*inbound); capped {
		return InboundBufferAdvice{
			Tag:          tag,
			State:        InboundBufferCapped,
			NotsentLowat: value,
			Reason:       "streamSettings.sockopt.customSockopt carries TCP_NOTSENT_LOWAT",
		}
	}
	return InboundBufferAdvice{
		Tag:     tag,
		State:   InboundBufferUncapped,
		Reason:  "streamSettings.sockopt has no TCP_NOTSENT_LOWAT in force; data pulled from the origin for a slow client is unbounded",
		Snippet: InboundBufferSnippet,
	}
}

// InboundBufferAdviser reads a runtime's Xray config and reports whether one
// inbound carries a queued-data cap that Xray will apply.
//
// It reads the config the same way the rest of RayLimit does: through the
// config path hints of the runtime, with container mounts already translated
// to host paths. It never writes.
type InboundBufferAdviser struct {
	readFile fileReadFunc
	readDir  dirReadFunc
	statPath pathStatFunc
}

// NewInboundBufferAdviser returns the default adviser.
func NewInboundBufferAdviser() InboundBufferAdviser {
	return InboundBufferAdviser{
		readFile: os.ReadFile,
		readDir:  os.ReadDir,
		statPath: os.Stat,
	}
}

// inboundBufferState is what the config walk found for one tag.
type inboundBufferState struct {
	sawReadableConfig bool
	foundMatchingTag  bool
	foundCap          bool
	notsentLowat      int64
	hadConfigIssues   bool
	issuePaths        []string
}

// Advise returns the buffer advice for one inbound tag of the runtime.
func (d InboundBufferAdviser) Advise(ctx context.Context, target RuntimeTarget, inboundTag string) (InboundBufferAdvice, error) {
	d = d.withDefaults()

	tag := strings.TrimSpace(inboundTag)
	if tag == "" {
		return InboundBufferAdvice{}, errors.New("inbound tag is required")
	}
	if err := ctx.Err(); err != nil {
		return InboundBufferAdvice{}, err
	}

	configPaths := uniqueConfigPaths(inspectionConfigPaths(target))
	if len(configPaths) == 0 {
		return InboundBufferAdvice{
			Tag:    tag,
			State:  InboundBufferNotInspected,
			Reason: "no Xray config path is known for this runtime, so its sockopt could not be read",
		}, nil
	}

	state := inboundBufferState{}
	for _, configPath := range configPaths {
		if err := ctx.Err(); err != nil {
			return InboundBufferAdvice{}, err
		}
		if err := d.inspectPath(ctx, configPath, tag, &state); err != nil {
			return InboundBufferAdvice{}, err
		}
	}
	return d.buildAdvice(tag, state), nil
}

func (d InboundBufferAdviser) withDefaults() InboundBufferAdviser {
	if d.readFile == nil {
		d.readFile = os.ReadFile
	}
	if d.readDir == nil {
		d.readDir = os.ReadDir
	}
	if d.statPath == nil {
		d.statPath = os.Stat
	}
	return d
}

func (d InboundBufferAdviser) inspectPath(ctx context.Context, path string, tag string, state *inboundBufferState) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := d.statPath(path)
	if err != nil {
		state.hadConfigIssues = true
		state.issuePaths = appendUniqueString(state.issuePaths, path)
		return nil
	}
	if info.IsDir() {
		return d.inspectDir(ctx, path, tag, state)
	}
	return d.inspectFile(ctx, path, tag, state)
}

func (d InboundBufferAdviser) inspectDir(ctx context.Context, dirPath string, tag string, state *inboundBufferState) error {
	entries, err := d.readDir(dirPath)
	if err != nil {
		state.hadConfigIssues = true
		state.issuePaths = appendUniqueString(state.issuePaths, dirPath)
		return nil
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".json") {
			continue
		}
		if err := d.inspectFile(ctx, filepath.Join(dirPath, entry.Name()), tag, state); err != nil {
			return err
		}
	}
	return nil
}

func (d InboundBufferAdviser) inspectFile(ctx context.Context, filePath string, tag string, state *inboundBufferState) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	data, err := d.readFile(filePath)
	if err != nil {
		state.hadConfigIssues = true
		state.issuePaths = appendUniqueString(state.issuePaths, filePath)
		return nil
	}
	var document xrayConfigDocument
	if err := json.Unmarshal(data, &document); err != nil {
		state.hadConfigIssues = true
		state.issuePaths = appendUniqueString(state.issuePaths, filePath)
		return nil
	}
	state.sawReadableConfig = true

	for i := range document.Inbounds {
		if strings.TrimSpace(document.Inbounds[i].Tag) != tag {
			continue
		}
		state.foundMatchingTag = true
		if value, capped := inboundNotsentLowat(document.Inbounds[i]); capped {
			state.foundCap = true
			state.notsentLowat = value
		}
	}
	return nil
}

// buildAdvice turns the config walk into advice. A cap that was read wins;
// otherwise the inbound is uncapped only if the config was read cleanly and
// the tag was found there.
func (d InboundBufferAdviser) buildAdvice(tag string, state inboundBufferState) InboundBufferAdvice {
	switch {
	case state.foundCap:
		return InboundBufferAdvice{
			Tag:          tag,
			State:        InboundBufferCapped,
			NotsentLowat: state.notsentLowat,
			Reason:       "streamSettings.sockopt.customSockopt carries TCP_NOTSENT_LOWAT",
		}
	case state.foundMatchingTag && !state.hadConfigIssues:
		return InboundBufferAdvice{
			Tag:     tag,
			State:   InboundBufferUncapped,
			Reason:  "streamSettings.sockopt has no TCP_NOTSENT_LOWAT in force; data pulled from the origin for a slow client is unbounded",
			Snippet: InboundBufferSnippet,
		}
	case state.foundMatchingTag:
		// The tag was seen in one file but another could not be read, so a
		// cap there cannot be ruled out. Saying uncapped would be a guess.
		return InboundBufferAdvice{
			Tag:    tag,
			State:  InboundBufferNotInspected,
			Reason: fmt.Sprintf("the Xray config could not be read completely (%s), so whether inbound %q caps queued data is unknown", summarizeAPICapabilityPaths(state.issuePaths), tag),
		}
	default:
		return InboundBufferAdvice{
			Tag:    tag,
			State:  InboundBufferNotInspected,
			Reason: fmt.Sprintf("no readable Xray config defines an inbound with tag %q", tag),
		}
	}
}
