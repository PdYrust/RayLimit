package discovery

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAPICapabilityDetectorMarksUnknownWhenNoConfigHintExists(t *testing.T) {
	target := RuntimeTarget{
		Source:      DiscoverySourceHostProcess,
		Identity:    RuntimeIdentity{Name: "edge-a", Binary: "xray"},
		HostProcess: &HostProcessCandidate{PID: 1001},
	}

	enriched, err := NewAPICapabilityDetectorWithContainerCLI("docker").EnrichTarget(context.Background(), target)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if enriched.APICapability == nil {
		t.Fatal("expected api capability to be populated")
	}

	if enriched.APICapability.Status != APICapabilityStatusUnknown {
		t.Fatalf("expected unknown api capability, got %#v", enriched.APICapability)
	}
	if enriched.APICapability.Limitation != APICapabilityLimitationMissingConfigHint {
		t.Fatalf("expected missing-config-hint limitation, got %#v", enriched.APICapability)
	}
}

func TestAPICapabilityDetectorMarksUnknownWhenConfigIsUnreadable(t *testing.T) {
	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "config.json")
	if err := os.WriteFile(configPath, []byte(`{}`), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	info, err := os.Stat(configPath)
	if err != nil {
		t.Fatalf("stat config: %v", err)
	}

	detector := APICapabilityDetector{
		readFile: func(string) ([]byte, error) {
			return nil, fs.ErrPermission
		},
		readDir: os.ReadDir,
		statPath: func(string) (os.FileInfo, error) {
			return info, nil
		},
	}

	target := RuntimeTarget{
		Source:   DiscoverySourceHostProcess,
		Identity: RuntimeIdentity{Name: "edge-a", Binary: "xray"},
		HostProcess: &HostProcessCandidate{
			PID:         1001,
			ConfigPaths: []string{configPath},
		},
	}

	enriched, err := detector.EnrichTarget(context.Background(), target)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if enriched.APICapability == nil || enriched.APICapability.Status != APICapabilityStatusUnknown {
		t.Fatalf("expected unknown api capability, got %#v", enriched.APICapability)
	}

	if enriched.APICapability.Limitation != APICapabilityLimitationPermissionDenied {
		t.Fatalf("expected permission-denied api capability limitation, got %#v", enriched.APICapability)
	}
	if !strings.Contains(enriched.APICapability.Reason, configPath) {
		t.Fatalf("expected api capability reason to mention unreadable config path, got %#v", enriched.APICapability)
	}
	if !strings.Contains(enriched.APICapability.Reason, "Run RayLimit as root") {
		t.Fatalf("unexpected api capability reason: %#v", enriched.APICapability)
	}
}

func TestAPICapabilityDetectorDetectsAPIFromReadableConfig(t *testing.T) {
	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "config.json")
	config := `{
  "api": {
    "tag": "api",
    "services": ["StatsService", "HandlerService"]
  },
  "inbounds": [
    {
      "tag": "api",
      "listen": "127.0.0.1",
      "port": 10085
    }
  ]
}`
	if err := os.WriteFile(configPath, []byte(config), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	target := RuntimeTarget{
		Source:   DiscoverySourceHostProcess,
		Identity: RuntimeIdentity{Name: "edge-a", Binary: "xray"},
		HostProcess: &HostProcessCandidate{
			PID:         1001,
			ConfigPaths: []string{configPath},
		},
	}

	enriched, err := NewAPICapabilityDetectorWithContainerCLI("docker").EnrichTarget(context.Background(), target)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if enriched.APICapability == nil || enriched.APICapability.Status != APICapabilityStatusLikelyConfigured {
		t.Fatalf("expected likely configured api capability, got %#v", enriched.APICapability)
	}

	if len(enriched.APIEndpoints) != 1 {
		t.Fatalf("expected 1 api endpoint, got %#v", enriched.APIEndpoints)
	}

	if enriched.APIEndpoints[0].Address != "127.0.0.1" || enriched.APIEndpoints[0].Port != 10085 {
		t.Fatalf("unexpected api endpoint: %#v", enriched.APIEndpoints[0])
	}
}

func TestAPICapabilityDetectorUsesResolvedHostProcessConfigHints(t *testing.T) {
	tempDir := t.TempDir()
	resolvedConfigPath := filepath.Join(tempDir, "proc", "1001", "root", "etc", "xray", "config.json")
	if err := os.MkdirAll(filepath.Dir(resolvedConfigPath), 0o755); err != nil {
		t.Fatalf("create config parent: %v", err)
	}

	config := `{
  "api": {
    "tag": "api",
    "services": ["StatsService"]
  },
  "inbounds": [
    {
      "tag": "api",
      "listen": "127.0.0.1",
      "port": 10085
    }
  ]
}`
	if err := os.WriteFile(resolvedConfigPath, []byte(config), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	target := RuntimeTarget{
		Source:   DiscoverySourceHostProcess,
		Identity: RuntimeIdentity{Name: "edge-a", Binary: "xray"},
		HostProcess: &HostProcessCandidate{
			PID:                 1001,
			ConfigPaths:         []string{"/etc/xray/config.json"},
			ResolvedConfigPaths: []string{resolvedConfigPath},
		},
	}

	enriched, err := NewAPICapabilityDetectorWithContainerCLI("docker").EnrichTarget(context.Background(), target)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if enriched.APICapability == nil || enriched.APICapability.Status != APICapabilityStatusLikelyConfigured {
		t.Fatalf("expected likely configured api capability, got %#v", enriched.APICapability)
	}
	if len(enriched.APIEndpoints) != 1 || enriched.APIEndpoints[0].Port != 10085 {
		t.Fatalf("unexpected api endpoints: %#v", enriched.APIEndpoints)
	}
}

func TestAPICapabilityDetectorMapsContainerizedHostProcessAPIEndpointToPublishedHostPort(t *testing.T) {
	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "config.json")
	config := `{
  "api": {
    "tag": "api",
    "services": ["StatsService"]
  },
  "inbounds": [
    {
      "tag": "api",
      "listen": "127.0.0.1",
      "port": 10085
    }
  ]
}`
	if err := os.WriteFile(configPath, []byte(config), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	detector := APICapabilityDetector{
		readFile: os.ReadFile,
		readDir:  os.ReadDir,
		statPath: os.Stat,
		inspectDocker: func(context.Context, []string) (map[string]dockerContainerInspect, error) {
			return map[string]dockerContainerInspect{
				"container-1": {
					ID: "container-1",
					Ports: []dockerPortBinding{
						{
							ContainerPort: 10085,
							Protocol:      "tcp",
							HostIP:        "127.0.0.1",
							HostPort:      11085,
						},
					},
				},
			}, nil
		},
	}

	target := RuntimeTarget{
		Source:   DiscoverySourceHostProcess,
		Identity: RuntimeIdentity{Name: "edge-a", Binary: "xray"},
		HostProcess: &HostProcessCandidate{
			PID:         1001,
			ContainerID: "container-1",
			ConfigPaths: []string{configPath},
		},
	}

	enriched, err := detector.EnrichTarget(context.Background(), target)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if len(enriched.APIEndpoints) != 1 || enriched.APIEndpoints[0].Port != 10085 {
		t.Fatalf("unexpected internal api endpoints: %#v", enriched.APIEndpoints)
	}
	if len(enriched.ReachableAPIEndpoints) != 1 {
		t.Fatalf("expected 1 host-reachable api endpoint, got %#v", enriched.ReachableAPIEndpoints)
	}
	if enriched.ReachableAPIEndpoints[0].Address != "127.0.0.1" || enriched.ReachableAPIEndpoints[0].Port != 11085 {
		t.Fatalf("unexpected host-reachable api endpoint: %#v", enriched.ReachableAPIEndpoints[0])
	}
}

func TestAPICapabilityDetectorLeavesContainerizedHostProcessWithoutReachableEndpointWhenPortMappingIsUnavailable(t *testing.T) {
	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "config.json")
	config := `{
  "api": {
    "tag": "api",
    "services": ["StatsService"]
  },
  "inbounds": [
    {
      "tag": "api",
      "listen": "127.0.0.1",
      "port": 10085
    }
  ]
}`
	if err := os.WriteFile(configPath, []byte(config), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	detector := APICapabilityDetector{
		readFile: os.ReadFile,
		readDir:  os.ReadDir,
		statPath: os.Stat,
		inspectDocker: func(context.Context, []string) (map[string]dockerContainerInspect, error) {
			return map[string]dockerContainerInspect{}, nil
		},
	}

	target := RuntimeTarget{
		Source:   DiscoverySourceHostProcess,
		Identity: RuntimeIdentity{Name: "edge-a", Binary: "xray"},
		HostProcess: &HostProcessCandidate{
			PID:         1001,
			ContainerID: "container-1",
			ConfigPaths: []string{configPath},
		},
	}

	enriched, err := detector.EnrichTarget(context.Background(), target)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if len(enriched.APIEndpoints) != 1 || enriched.APIEndpoints[0].Port != 10085 {
		t.Fatalf("unexpected internal api endpoints: %#v", enriched.APIEndpoints)
	}
	if len(enriched.ReachableAPIEndpoints) != 0 {
		t.Fatalf("expected no host-reachable api endpoints, got %#v", enriched.ReachableAPIEndpoints)
	}
}

func TestAPICapabilityDetectorDerivesAPIEndpointFromRoutingRule(t *testing.T) {
	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "config.json")
	config := `{
  "api": {
    "tag": "api",
    "services": ["StatsService"]
  },
  "inbounds": [
    {
      "tag": "api-in",
      "listen": "127.0.0.1",
      "port": 10085
    }
  ],
  "routing": {
    "rules": [
      {
        "type": "field",
        "inboundTag": ["api-in"],
        "outboundTag": "api"
      }
    ]
  }
}`
	if err := os.WriteFile(configPath, []byte(config), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	target := RuntimeTarget{
		Source:   DiscoverySourceHostProcess,
		Identity: RuntimeIdentity{Name: "edge-a", Binary: "xray"},
		HostProcess: &HostProcessCandidate{
			PID:         1001,
			ConfigPaths: []string{configPath},
		},
	}

	enriched, err := NewAPICapabilityDetectorWithContainerCLI("docker").EnrichTarget(context.Background(), target)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if enriched.APICapability == nil || enriched.APICapability.Status != APICapabilityStatusLikelyConfigured {
		t.Fatalf("expected likely configured api capability, got %#v", enriched.APICapability)
	}
	if !strings.Contains(enriched.APICapability.Reason, "routing-assisted API inbound") {
		t.Fatalf("unexpected api capability reason: %#v", enriched.APICapability)
	}
	if len(enriched.APIEndpoints) != 1 {
		t.Fatalf("expected 1 api endpoint, got %#v", enriched.APIEndpoints)
	}
	if enriched.APIEndpoints[0].Name != "api-in" || enriched.APIEndpoints[0].Address != "127.0.0.1" || enriched.APIEndpoints[0].Port != 10085 {
		t.Fatalf("unexpected api endpoint: %#v", enriched.APIEndpoints[0])
	}
}

func TestAPICapabilityDetectorMarksNotEvidentWhenReadableConfigHasNoAPI(t *testing.T) {
	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "config.json")
	config := `{
  "inbounds": [
    {
      "tag": "socks-in",
      "listen": "127.0.0.1",
      "port": 1080
    }
  ]
}`
	if err := os.WriteFile(configPath, []byte(config), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	target := RuntimeTarget{
		Source:   DiscoverySourceHostProcess,
		Identity: RuntimeIdentity{Name: "edge-a", Binary: "xray"},
		HostProcess: &HostProcessCandidate{
			PID:         1001,
			ConfigPaths: []string{configPath},
		},
	}

	enriched, err := NewAPICapabilityDetectorWithContainerCLI("docker").EnrichTarget(context.Background(), target)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if enriched.APICapability == nil || enriched.APICapability.Status != APICapabilityStatusNotEvident {
		t.Fatalf("expected not_evident api capability, got %#v", enriched.APICapability)
	}

	if len(enriched.APIEndpoints) != 0 {
		t.Fatalf("expected no api endpoints, got %#v", enriched.APIEndpoints)
	}
}

func TestAPICapabilityDetectorLeavesAPIEndpointUnknownWhenRoutingDoesNotReachAPITag(t *testing.T) {
	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "config.json")
	config := `{
  "api": {
    "tag": "api",
    "services": ["StatsService"]
  },
  "inbounds": [
    {
      "tag": "api-in",
      "listen": "127.0.0.1",
      "port": 10085
    }
  ],
  "routing": {
    "rules": [
      {
        "type": "field",
        "inboundTag": ["api-in"],
        "outboundTag": "direct"
      }
    ]
  }
}`
	if err := os.WriteFile(configPath, []byte(config), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	target := RuntimeTarget{
		Source:   DiscoverySourceHostProcess,
		Identity: RuntimeIdentity{Name: "edge-a", Binary: "xray"},
		HostProcess: &HostProcessCandidate{
			PID:         1001,
			ConfigPaths: []string{configPath},
		},
	}

	enriched, err := NewAPICapabilityDetectorWithContainerCLI("docker").EnrichTarget(context.Background(), target)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if enriched.APICapability == nil || enriched.APICapability.Status != APICapabilityStatusLikelyConfigured {
		t.Fatalf("expected likely configured api capability, got %#v", enriched.APICapability)
	}
	if !strings.Contains(enriched.APICapability.Reason, "no API inbound was evident") {
		t.Fatalf("unexpected api capability reason: %#v", enriched.APICapability)
	}
	if len(enriched.APIEndpoints) != 0 {
		t.Fatalf("expected no api endpoints, got %#v", enriched.APIEndpoints)
	}
}

func TestAPICapabilityDetectorReturnsUnknownForPartialConfigHints(t *testing.T) {
	tempDir := t.TempDir()
	readablePath := filepath.Join(tempDir, "10_base.json")
	if err := os.WriteFile(readablePath, []byte(`{"inbounds":[{"tag":"socks","listen":"127.0.0.1","port":1080}]}`), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	target := RuntimeTarget{
		Source:   DiscoverySourceHostProcess,
		Identity: RuntimeIdentity{Name: "edge-a", Binary: "xray"},
		HostProcess: &HostProcessCandidate{
			PID:         1001,
			ConfigPaths: []string{readablePath, filepath.Join(tempDir, "missing.json")},
		},
	}

	enriched, err := NewAPICapabilityDetectorWithContainerCLI("docker").EnrichTarget(context.Background(), target)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if enriched.APICapability == nil || enriched.APICapability.Status != APICapabilityStatusUnknown {
		t.Fatalf("expected unknown api capability, got %#v", enriched.APICapability)
	}
	if enriched.APICapability.Limitation != APICapabilityLimitationMissingConfigPath {
		t.Fatalf("expected missing-config-path api capability limitation, got %#v", enriched.APICapability)
	}
	if !strings.Contains(enriched.APICapability.Reason, "missing paths") {
		t.Fatalf("unexpected api capability reason: %#v", enriched.APICapability)
	}
}

func TestAPICapabilityDetectorAggregatesConfigDirectoryHints(t *testing.T) {
	tempDir := t.TempDir()
	configDir := filepath.Join(tempDir, "confdir")
	if err := os.MkdirAll(configDir, 0o755); err != nil {
		t.Fatalf("create config dir: %v", err)
	}

	if err := os.WriteFile(filepath.Join(configDir, "10_api.json"), []byte(`{"api":{"tag":"api","services":["StatsService"]}}`), 0o644); err != nil {
		t.Fatalf("write api config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(configDir, "20_inbounds.json"), []byte(`{"inbounds":[{"tag":"api","listen":"127.0.0.1","port":10085}]}`), 0o644); err != nil {
		t.Fatalf("write inbound config: %v", err)
	}

	target := RuntimeTarget{
		Source:   DiscoverySourceHostProcess,
		Identity: RuntimeIdentity{Name: "edge-a", Binary: "xray"},
		HostProcess: &HostProcessCandidate{
			PID:         1001,
			ConfigPaths: []string{configDir},
		},
	}

	enriched, err := NewAPICapabilityDetectorWithContainerCLI("docker").EnrichTarget(context.Background(), target)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if enriched.APICapability == nil || enriched.APICapability.Status != APICapabilityStatusLikelyConfigured {
		t.Fatalf("expected likely configured api capability, got %#v", enriched.APICapability)
	}

	if len(enriched.APIEndpoints) != 1 || enriched.APIEndpoints[0].Port != 10085 {
		t.Fatalf("unexpected api endpoints: %#v", enriched.APIEndpoints)
	}
}

func TestAPICapabilityDetectorDetectsAPIFromDockerConfigHints(t *testing.T) {
	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "config.json")
	config := `{
  "api": {
    "tag": "api",
    "services": ["StatsService"]
  },
  "inbounds": [
    {
      "tag": "api",
      "listen": "127.0.0.1",
      "port": 10085
    }
  ]
}`
	if err := os.WriteFile(configPath, []byte(config), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	target := RuntimeTarget{
		Source:   DiscoverySourceDockerContainer,
		Identity: RuntimeIdentity{Name: "raylimit-xray-test", Binary: "xray"},
		DockerContainer: &DockerContainerCandidate{
			ID:          "container-1",
			Name:        "raylimit-xray-test",
			ConfigPaths: []string{configPath},
		},
	}

	enriched, err := // A stub inspect keeps this off the host's container runtime.
		NewAPICapabilityDetectorWithContainerCLI("docker", WithDockerInspect(func(context.Context, []string) (map[string]dockerContainerInspect, error) {
			return map[string]dockerContainerInspect{}, nil
		})).EnrichTarget(context.Background(), target)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if enriched.APICapability == nil || enriched.APICapability.Status != APICapabilityStatusLikelyConfigured {
		t.Fatalf("expected likely configured api capability, got %#v", enriched.APICapability)
	}

	if len(enriched.APIEndpoints) != 1 || enriched.APIEndpoints[0].Port != 10085 {
		t.Fatalf("unexpected api endpoints: %#v", enriched.APIEndpoints)
	}
}

func TestAPICapabilityDetectorFlagsMissingStatsUserOnlineService(t *testing.T) {
	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "config.json")
	config := `{
  "api": {
    "tag": "api",
    "services": ["StatsService"]
  },
  "inbounds": [
    {
      "tag": "api",
      "listen": "127.0.0.1",
      "port": 10085
    }
  ]
}`
	if err := os.WriteFile(configPath, []byte(config), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	target := RuntimeTarget{
		Source:   DiscoverySourceHostProcess,
		Identity: RuntimeIdentity{Name: "edge-a", Binary: "xray"},
		HostProcess: &HostProcessCandidate{
			PID:         1001,
			ConfigPaths: []string{configPath},
		},
	}

	enriched, err := NewAPICapabilityDetectorWithContainerCLI("docker").EnrichTarget(context.Background(), target)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if enriched.APICapability == nil || enriched.APICapability.Status != APICapabilityStatusLikelyConfigured {
		t.Fatalf("expected likely configured api capability, got %#v", enriched.APICapability)
	}
	if enriched.APICapability.Limitation != APICapabilityLimitationStatsUserOnlineNotEnabled {
		t.Fatalf("expected stats-user-online-not-enabled limitation, got %#v", enriched.APICapability)
	}
	if enriched.APICapability.StatsUserOnline == nil || *enriched.APICapability.StatsUserOnline {
		t.Fatalf("expected StatsUserOnline to be observed as not enabled, got %#v", enriched.APICapability)
	}
}

func TestAPICapabilityDetectorAcceptsStatsUserOnlineServiceCaseInsensitively(t *testing.T) {
	tempDir := t.TempDir()
	configPath := filepath.Join(tempDir, "config.json")
	config := `{
  "api": {
    "tag": "api",
    "services": ["StatsService", "statsuseronline"]
  },
  "inbounds": [
    {
      "tag": "api",
      "listen": "127.0.0.1",
      "port": 10085
    }
  ]
}`
	if err := os.WriteFile(configPath, []byte(config), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	target := RuntimeTarget{
		Source:   DiscoverySourceHostProcess,
		Identity: RuntimeIdentity{Name: "edge-a", Binary: "xray"},
		HostProcess: &HostProcessCandidate{
			PID:         1001,
			ConfigPaths: []string{configPath},
		},
	}

	enriched, err := NewAPICapabilityDetectorWithContainerCLI("docker").EnrichTarget(context.Background(), target)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}

	if enriched.APICapability == nil || enriched.APICapability.Status != APICapabilityStatusLikelyConfigured {
		t.Fatalf("expected likely configured api capability, got %#v", enriched.APICapability)
	}
	if enriched.APICapability.Limitation != "" {
		t.Fatalf("expected no api capability limitation, got %#v", enriched.APICapability)
	}
	if enriched.APICapability.StatsUserOnline == nil || !*enriched.APICapability.StatsUserOnline {
		t.Fatalf("expected StatsUserOnline to be observed as enabled, got %#v", enriched.APICapability)
	}
}

// `--ip all` can be scoped to one runtime only through the socket mark the
// inbounds share. EnrichTarget must read it from the config, and must not
// pretend a mark is usable when the inbounds disagree.
func TestEnrichTargetReadsSharedInboundSocketMark(t *testing.T) {
	cases := map[string]struct {
		config string
		want   uint32
		reason string
	}{
		"one mark on every inbound": {
			config: `{"inbounds":[
				{"tag":"a","listen":"127.0.0.1","port":1080,"streamSettings":{"sockopt":{"mark":255}}},
				{"tag":"b","listen":"127.0.0.1","port":1081,"streamSettings":{"sockopt":{"mark":255}}}]}`,
			want:   255,
			reason: "share one",
		},
		"no inbound has a mark": {
			config: `{"inbounds":[{"tag":"a","listen":"127.0.0.1","port":1080}]}`,
			want:   0,
			reason: "no client inbound carries",
		},
		"inbounds disagree": {
			config: `{"inbounds":[
				{"tag":"a","listen":"127.0.0.1","port":1080,"streamSettings":{"sockopt":{"mark":255}}},
				{"tag":"b","listen":"127.0.0.1","port":1081,"streamSettings":{"sockopt":{"mark":254}}}]}`,
			want:   0,
			reason: "do not share",
		},
		"one inbound lacks the mark": {
			config: `{"inbounds":[
				{"tag":"a","listen":"127.0.0.1","port":1080,"streamSettings":{"sockopt":{"mark":255}}},
				{"tag":"b","listen":"127.0.0.1","port":1081}]}`,
			want:   0,
			reason: "do not share",
		},
		// The API inbound carries no client traffic, so it is exempt: an
		// unmarked API inbound must not block an otherwise consistent mark.
		"only the api inbound lacks the mark": {
			config: `{"api":{"tag":"api","services":["StatsService"]},"inbounds":[
				{"tag":"api","listen":"127.0.0.1","port":10085},
				{"tag":"a","listen":"127.0.0.1","port":1080,"streamSettings":{"sockopt":{"mark":255}}}]}`,
			want:   255,
			reason: "share one",
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			configPath := writeXrayAPIConfig(t, tc.config)
			enriched, err := (APICapabilityDetector{}).EnrichTarget(context.Background(), testXrayEvidenceTarget(t, configPath))
			if err != nil {
				t.Fatalf("enrich: %v", err)
			}
			if enriched.APICapability == nil || enriched.APICapability.SocketMark != tc.want {
				t.Fatalf("socket mark = %d, want %d (%#v)", enriched.APICapability.SocketMark, tc.want, enriched.APICapability)
			}
			if !strings.Contains(enriched.APICapability.SocketMarkReason, tc.reason) {
				t.Fatalf("reason %q must mention %q", enriched.APICapability.SocketMarkReason, tc.reason)
			}
		})
	}
}

// The session runtime is what the tc planner keys on, so the mark has to make
// it from the target into the runtime unchanged.
func TestSessionRuntimeFromTargetCarriesSocketMark(t *testing.T) {
	target := RuntimeTarget{
		Source:        DiscoverySourceHostProcess,
		Identity:      RuntimeIdentity{Name: "xray", Binary: "xray"},
		HostProcess:   &HostProcessCandidate{PID: 1, ExecutablePath: "/usr/local/bin/xray"},
		APICapability: &APICapability{Status: APICapabilityStatusLikelyConfigured, SocketMark: 255},
	}
	runtime, err := SessionRuntimeFromTarget(target)
	if err != nil {
		t.Fatalf("runtime from target: %v", err)
	}
	if runtime.SocketMark != 255 {
		t.Fatalf("runtime socket mark = %d, want 255", runtime.SocketMark)
	}
}
