package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPatchYAMLRulesPreservesCommentsAndAnchors(t *testing.T) {
	input := `# Top file comment
port: 7890 # keep inline comment
allow-lan: true

default-proxy: &default_proxy
  type: direct

# Rules section header
rules:
  # Keep comment for existing rule
  - DOMAIN-SUFFIX,example.com,DIRECT # existing inline
  - MATCH,DIRECT
`

	patched, err := PatchYAMLRules([]byte(input), []string{
		"DOMAIN,new.example.org,DIRECT",
		"DOMAIN-SUFFIX,example.com,DIRECT",
		"IP-CIDR,1.2.3.4/32,DIRECT,no-resolve",
		"MATCH,DIRECT",
	})
	require.NoError(t, err)

	out := string(patched)
	require.Contains(t, out, "# Top file comment")
	require.Contains(t, out, "# keep inline comment")
	require.Contains(t, out, "&default_proxy")
	require.Contains(t, out, "# Keep comment for existing rule")
	require.Contains(t, out, "# existing inline")
	require.Contains(t, out, "DOMAIN,new.example.org,DIRECT")
	require.Contains(t, out, "IP-CIDR,1.2.3.4/32,DIRECT,no-resolve")

	raw, err := UnmarshalRawConfig(patched)
	require.NoError(t, err)
	require.Equal(t, []string{
		"DOMAIN,new.example.org,DIRECT",
		"DOMAIN-SUFFIX,example.com,DIRECT",
		"IP-CIDR,1.2.3.4/32,DIRECT,no-resolve",
		"MATCH,DIRECT",
	}, raw.Rule)
}

func TestPatchYAMLRulesRejectsAlias(t *testing.T) {
	input := `shared: &shared_rules
  - MATCH,DIRECT
rules: *shared_rules
`
	_, err := PatchYAMLRules([]byte(input), []string{"MATCH,DIRECT"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "YAML alias")
}

func TestPatchYAMLRulesAddsMissingSection(t *testing.T) {
	input := "port: 7890\n"
	patched, err := PatchYAMLRules([]byte(input), []string{"DOMAIN,a.com,DIRECT", "MATCH,DIRECT"})
	require.NoError(t, err)

	raw, err := UnmarshalRawConfig(patched)
	require.NoError(t, err)
	require.Equal(t, []string{"DOMAIN,a.com,DIRECT", "MATCH,DIRECT"}, raw.Rule)
}

func TestPatchYAMLDNSPoliciesAndExtractOrder(t *testing.T) {
	input := `# Config comment
port: 7890
dns:
  enable: true
  enhanced-mode: fake-ip
  nameserver:
    - 223.5.5.5
  fallback:
    - https://1.1.1.1/dns-query
  nameserver-policy:
    # corp comment
    '+.corp.local': 10.0.0.1
  fake-ip-filter:
    - '*.lan'
hosts:
  nas.local: 192.168.1.10
`

	nsp := []NameServerPolicyEntry{
		{Pattern: "+.first.example", Servers: []string{"https://1.1.1.1/dns-query", "8.8.8.8"}},
		{Pattern: "+.corp.local", Servers: []string{"10.0.0.1"}},
	}
	filter := []string{"*.lan", "+.stun.example.com"}
	hosts := []HostEntry{
		{Domain: "second.local", Values: []string{"192.168.1.20"}},
		{Domain: "nas.local", Values: []string{"192.168.1.10", "192.168.1.11"}},
	}

	patched, err := PatchYAMLDNSPolicies([]byte(input), DNSPolicyPatch{
		NameServerPolicy: &nsp,
		FakeIPFilter:     &filter,
		Hosts:            &hosts,
	})
	require.NoError(t, err)
	out := string(patched)
	require.Contains(t, out, "# Config comment")
	require.Contains(t, out, "# corp comment")

	rawCfg, err := UnmarshalRawConfig(patched)
	require.NoError(t, err)

	snap := ExtractDNSPolicies(patched, rawCfg)
	require.True(t, snap.DNSEnabled)
	require.Equal(t, "fake-ip", snap.EnhancedMode)
	require.Equal(t, "blacklist", snap.FakeIPFilterMode)
	require.Equal(t, nsp, snap.NameServerPolicy)
	require.Equal(t, filter, snap.FakeIPFilter)
	require.Equal(t, hosts, snap.Hosts)
	require.Contains(t, snap.AvailableServers, "223.5.5.5")
	require.Contains(t, snap.AvailableServers, "https://1.1.1.1/dns-query")
	require.Contains(t, snap.AvailableServers, "10.0.0.1")
}

func TestAtomicWriteFilePreservesMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte("old: 1\n"), 0o600))

	require.NoError(t, AtomicWriteFile(path, []byte("new: 2\n"), 0o644))
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "new: 2\n", string(data))

	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	for _, e := range entries {
		require.False(t, strings.HasPrefix(e.Name(), ".mihomo-edit-"))
	}
}
