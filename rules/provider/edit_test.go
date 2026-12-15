package provider

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/metacubex/mihomo/component/resource"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	RC "github.com/metacubex/mihomo/rules/common"

	"github.com/stretchr/testify/require"
)

func testClassicalParser(tp, payload, target string, params []string, _ map[string][]C.Rule) (C.Rule, error) {
	switch tp {
	case "DOMAIN":
		return RC.NewDomain(payload, target), nil
	case "DOMAIN-SUFFIX":
		return RC.NewDomainSuffix(payload, target), nil
	case "IP-CIDR":
		isSrc, noResolve := RC.ParseParams(params)
		return RC.NewIPCIDR(payload, target, RC.WithIPCIDRSourceIP(isSrc), RC.WithIPCIDRNoResolve(noResolve))
	default:
		return nil, ErrInvalidFormat
	}
}

func TestValidateRuleProviderContentStrict(t *testing.T) {
	// Valid YAML domain
	items, err := ValidateRuleProviderContent([]byte("# comment\npayload:\n  - '+.example.com'\n  - 'foo.bar'\n"), P.Domain, P.YamlRule, testClassicalParser)
	require.NoError(t, err)
	require.Equal(t, []string{"+.example.com", "foo.bar"}, items)

	// Invalid YAML domain containing slash must fail with line number
	_, err = ValidateRuleProviderContent([]byte("payload:\n  - 'example.com/path'\n"), P.Domain, P.YamlRule, testClassicalParser)
	require.Error(t, err)
	require.Contains(t, err.Error(), "line 2")

	// Empty YAML payload must succeed
	items, err = ValidateRuleProviderContent([]byte("payload: []\n"), P.Domain, P.YamlRule, testClassicalParser)
	require.NoError(t, err)
	require.Empty(t, items)

	// Valid Text IPCIDR with comments
	items, err = ValidateRuleProviderContent([]byte("# header\n// alt comment\n192.168.1.0/24\n10.0.0.1/32\n"), P.IPCIDR, P.TextRule, testClassicalParser)
	require.NoError(t, err)
	require.Equal(t, []string{"192.168.1.0/24", "10.0.0.1/32"}, items)

	// Invalid Text IPCIDR
	_, err = ValidateRuleProviderContent([]byte("192.168.1.0/24\nnot-a-cidr\n"), P.IPCIDR, P.TextRule, testClassicalParser)
	require.Error(t, err)
	require.Contains(t, err.Error(), "line 2")

	// Invalid Classical rule type MATCH
	_, err = ValidateRuleProviderContent([]byte("DOMAIN-SUFFIX,ok.com\nMATCH,DIRECT\n"), P.Classical, P.TextRule, testClassicalParser)
	require.Error(t, err)
	require.Contains(t, err.Error(), "line 2")
}

func TestFileRuleProviderLiveEditAndAppend(t *testing.T) {
	oldHome := C.Path.HomeDir()
	tmpDir := t.TempDir()
	C.SetHomeDir(tmpDir)
	defer C.SetHomeDir(oldHome)

	yamlPath := filepath.Join(tmpDir, "custom.yaml")
	initialYAML := "# My local direct domains\npayload:\n  - '+.initial.com' # keep me\n"
	require.NoError(t, os.WriteFile(yamlPath, []byte(initialYAML), 0o644))

	rp := NewRuleSetProvider("custom", P.Domain, P.YamlRule, 0, resource.NewFileVehicle(yamlPath), nil, nil, testClassicalParser)
	require.NoError(t, rp.Initial())
	defer rp.(*RuleSetProvider).Close()

	editable, ok := rp.(EditableRuleProvider)
	require.True(t, ok)
	require.True(t, editable.Editable())

	state, err := editable.GetContent()
	require.NoError(t, err)
	require.Equal(t, []string{"+.initial.com"}, state.Items)
	require.Equal(t, 1, state.RuleCount)

	// Verify initial match
	require.True(t, rp.Match(&C.Metadata{Host: "a.initial.com"}, C.RuleMatchHelper{}))
	require.False(t, rp.Match(&C.Metadata{Host: "a.added.org"}, C.RuleMatchHelper{}))

	// Append with deduplication
	added, state2, err := editable.AppendItems([]string{"+.initial.com", "+.added.org"}, true)
	require.NoError(t, err)
	require.Equal(t, 1, added)
	require.Equal(t, 2, state2.RuleCount)
	require.True(t, rp.Match(&C.Metadata{Host: "sub.added.org"}, C.RuleMatchHelper{}))

	// Comment preserved on disk
	diskBytes, err := os.ReadFile(yamlPath)
	require.NoError(t, err)
	require.Contains(t, string(diskBytes), "# My local direct domains")
	require.Contains(t, string(diskBytes), "# keep me")

	// Stale hash conflict rejected
	_, err = editable.UpdateItems([]string{"+.only.net"}, state.Hash)
	require.ErrorIs(t, err, ErrProviderConflict)

	// Update with valid hash succeeds and immediately reflects in Match
	state3, err := editable.UpdateItems([]string{"+.only.net"}, state2.Hash)
	require.NoError(t, err)
	require.Equal(t, 1, state3.RuleCount)
	require.False(t, rp.Match(&C.Metadata{Host: "a.initial.com"}, C.RuleMatchHelper{}))
	require.True(t, rp.Match(&C.Metadata{Host: "x.only.net"}, C.RuleMatchHelper{}))

	// Invalid content rejected without altering memory or disk
	_, err = editable.UpdateRawContent("payload:\n  - 'bad/domain'\n", state3.Hash)
	require.Error(t, err)
	require.True(t, rp.Match(&C.Metadata{Host: "x.only.net"}, C.RuleMatchHelper{}))

	// Empty list works seamlessly
	state4, err := editable.UpdateItems([]string{}, state3.Hash)
	require.NoError(t, err)
	require.Equal(t, 0, state4.RuleCount)
	require.False(t, rp.Match(&C.Metadata{Host: "x.only.net"}, C.RuleMatchHelper{}))
}

func TestNonEditableProvidersRejected(t *testing.T) {
	inline := NewInlineProvider("inline-set", P.Domain, []string{"example.com"}, testClassicalParser)
	_, ok := inline.(EditableRuleProvider)
	require.False(t, ok)

	httpRP := NewRuleSetProvider("remote", P.Domain, P.YamlRule, 0, resource.NewHTTPVehicle("https://example.com/r.yaml", "", "", nil, 0, 0), nil, nil, testClassicalParser)
	defer httpRP.(*RuleSetProvider).Close()
	require.False(t, httpRP.(EditableRuleProvider).Editable())
	_, err := httpRP.(EditableRuleProvider).GetContent()
	require.ErrorIs(t, err, ErrProviderNotEditable)
}
