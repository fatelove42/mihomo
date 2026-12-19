package executor

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/stretchr/testify/require"
)

func boolPtr(v bool) *bool { return &v }

func TestLiveEditRulesAndDNSPoliciesEndToEnd(t *testing.T) {
	oldHome := C.Path.HomeDir()
	oldCfg := C.Path.Config()
	tmpDir := t.TempDir()
	C.SetHomeDir(tmpDir)
	cfgPath := filepath.Join(tmpDir, "config.yaml")
	C.SetConfig(cfgPath)
	defer func() {
		C.SetHomeDir(oldHome)
		C.SetConfig(oldCfg)
		SetActiveConfigSource("", nil)
	}()

	cfgYAML := `# Main config comment
mode: rule
dns:
  enable: false
  enhanced-mode: fake-ip
  nameserver:
    - 223.5.5.5
  default-nameserver:
    - 223.5.5.5
  nameserver-policy:
    '+.corp.local': 10.0.0.1
  fake-ip-filter:
    - '*.lan'
hosts:
  my.nas.local: 192.168.1.10
rules:
  # Keep rule comment
  - DOMAIN-SUFFIX,alpha.example,DIRECT
  - MATCH,REJECT
`
	require.NoError(t, os.WriteFile(cfgPath, []byte(cfgYAML), 0o644))

	cfg, err := ParseWithPath(cfgPath)
	require.NoError(t, err)
	SetActiveConfigSource(cfgPath, []byte(cfgYAML))
	tunnel.UpdateProxies(cfg.Proxies, cfg.Providers)
	tunnel.UpdateRules(cfg.Rules, cfg.SubRules, cfg.RuleProviders)
	updateHosts(cfg.Hosts)

	// 1. Read raw rules
	rawState := GetRawRules()
	require.True(t, rawState.Editable)
	require.True(t, rawState.Persistable)
	require.Equal(t, []string{"DOMAIN-SUFFIX,alpha.example,DIRECT", "MATCH,REJECT"}, rawState.Rules)

	// 2. Insert rule at top
	insRes, err := InsertLiveRule(InsertRuleRequest{
		Rule:        "DOMAIN,beta.example,DIRECT",
		Position:    "top",
		Deduplicate: true,
		Persist:     boolPtr(true),
	})
	require.NoError(t, err)
	require.True(t, insRes.Inserted)
	require.Equal(t, 0, insRes.Index)
	require.Equal(t, []string{
		"DOMAIN,beta.example,DIRECT",
		"DOMAIN-SUFFIX,alpha.example,DIRECT",
		"MATCH,REJECT",
	}, insRes.Rules)

	// 3. Insert before MATCH
	insRes2, err := InsertLiveRule(InsertRuleRequest{
		Rule:        "IP-CIDR,1.2.3.4/32,DIRECT,no-resolve",
		Position:    "before_match",
		Deduplicate: true,
		Persist:     boolPtr(true),
	})
	require.NoError(t, err)
	require.Equal(t, 2, insRes2.Index)
	require.Equal(t, "IP-CIDR,1.2.3.4/32,DIRECT,no-resolve", insRes2.Rules[2])
	require.Equal(t, "MATCH,REJECT", insRes2.Rules[3])

	// 4. Reject invalid rule referencing nonexistent proxy
	_, err = UpdateLiveRules([]string{"DOMAIN,x.com,NON_EXISTENT_PROXY", "MATCH,DIRECT"}, true, insRes2.Hash)
	require.ErrorIs(t, err, ErrValidation)

	// 5. Reject stale hash conflict
	_, err = UpdateLiveRules([]string{"MATCH,DIRECT"}, true, rawState.Hash)
	require.ErrorIs(t, err, ErrConflict)

	// 6. Verify comments preserved on disk
	diskBytes, err := os.ReadFile(cfgPath)
	require.NoError(t, err)
	require.Contains(t, string(diskBytes), "# Main config comment")
	require.Contains(t, string(diskBytes), "# Keep rule comment")

	// 7. DNS policies quick-add: hosts + nameserver-policy + fake-ip-filter
	dnsState, err := QuickAddDNSPolicy(QuickDNSPolicyRequest{
		Kind:    "hosts",
		Pattern: "router.local",
		Values:  []string{"192.168.1.1"},
		Replace: true,
		Persist: boolPtr(true),
	})
	require.NoError(t, err)
	require.Len(t, dnsState.Hosts, 2)

	// Verify hosts hot-applied immediately in resolver.DefaultHosts
	node, ok := resolver.DefaultHosts.Search("router.local", false)
	require.True(t, ok)
	ip, err := node.RandIP()
	require.NoError(t, err)
	require.Equal(t, "192.168.1.1", ip.String())

	dnsState2, err := QuickAddDNSPolicy(QuickDNSPolicyRequest{
		Kind:     "nameserver-policy",
		Pattern:  "+.internal.dev",
		Values:   []string{"223.5.5.5"},
		Position: "top",
		Replace:  true,
		Persist:  boolPtr(true),
	})
	require.NoError(t, err)
	require.Equal(t, "+.internal.dev", dnsState2.NameServerPolicy[0].Pattern)

	dnsState3, err := QuickAddDNSPolicy(QuickDNSPolicyRequest{
		Kind:    "fake-ip-filter",
		Pattern: "+.game.example",
		Persist: boolPtr(true),
	})
	require.NoError(t, err)
	require.Contains(t, dnsState3.FakeIPFilter, "+.game.example")

	// 8. Verify memory-only config rejects persist=true but allows persist=false
	SetActiveConfigSource("", diskBytes)
	rawMem := GetRawRules()
	require.False(t, rawMem.Persistable)
	_, err = UpdateLiveRules([]string{"MATCH,DIRECT"}, true, "")
	require.ErrorIs(t, err, ErrNotPersistable)
	updatedMem, err := UpdateLiveRules([]string{"MATCH,DIRECT"}, false, "")
	require.NoError(t, err)
	require.Equal(t, []string{"MATCH,DIRECT"}, updatedMem.Rules)

	// Ensure re-parsing disk config succeeds cleanly
	_, err = config.Parse(diskBytes)
	require.NoError(t, err)
}

func TestConfigSyncPathResolutionAndWrite(t *testing.T) {
	oldSync := GetConfigSyncPath()
	defer SetConfigSyncPath(oldSync)
	t.Setenv("CONFIG_SYNC_PATH", "")

	root := t.TempDir()
	runDir := filepath.Join(root, "run")
	profilesDir := filepath.Join(root, "profiles")
	require.NoError(t, os.MkdirAll(runDir, 0o755))
	require.NoError(t, os.MkdirAll(profilesDir, 0o755))

	activePath := filepath.Join(runDir, "config.yaml")
	localProfile := filepath.Join(profilesDir, "local.yaml")

	// 1. Zero-config Nikki auto-sync when ../profiles/local.yaml exists
	SetConfigSyncPath("")
	require.Equal(t, "", resolveConfigSyncPath(activePath))
	require.NoError(t, os.WriteFile(localProfile, []byte("mode: rule\n"), 0o644))
	require.Equal(t, localProfile, resolveConfigSyncPath(activePath))
	require.NoError(t, writeConfigWithSync(activePath, []byte("mode: global\n")))
	synced, err := os.ReadFile(localProfile)
	require.NoError(t, err)
	require.Equal(t, "mode: global\n", string(synced))

	// 2. Explicit config-sync-path (relative and absolute) overrides default
	SetConfigSyncPath("../profiles/custom.yaml")
	customProfile := filepath.Join(profilesDir, "custom.yaml")
	require.Equal(t, customProfile, resolveConfigSyncPath(activePath))
	require.NoError(t, writeConfigWithSync(activePath, []byte("mode: direct\n")))
	syncedCustom, err := os.ReadFile(customProfile)
	require.NoError(t, err)
	require.Equal(t, "mode: direct\n", string(syncedCustom))
}
