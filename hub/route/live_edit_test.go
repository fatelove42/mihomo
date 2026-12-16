package route

import (
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/require"
)

type testRecorder struct {
	Code   int
	HeaderMap http.Header
	Body   *bytes.Buffer
}

func newTestRecorder() *testRecorder {
	return &testRecorder{
		Code:      http.StatusOK,
		HeaderMap: make(http.Header),
		Body:      &bytes.Buffer{},
	}
}

func (r *testRecorder) Header() http.Header         { return r.HeaderMap }
func (r *testRecorder) Write(p []byte) (int, error) { return r.Body.Write(p) }
func (r *testRecorder) WriteHeader(code int)        { r.Code = code }

func TestLiveRuleProviderAndDNSEndpoints(t *testing.T) {
	oldHome := C.Path.HomeDir()
	oldCfg := C.Path.Config()
	oldEmbed := embedMode
	tmpDir := t.TempDir()
	C.SetHomeDir(tmpDir)
	cfgPath := filepath.Join(tmpDir, "config.yaml")
	C.SetConfig(cfgPath)
	SetEmbedMode(false)
	defer func() {
		C.SetHomeDir(oldHome)
		C.SetConfig(oldCfg)
		SetEmbedMode(oldEmbed)
		executor.SetActiveConfigSource("", nil)
	}()

	providerPath := filepath.Join(tmpDir, "local-direct.yaml")
	require.NoError(t, os.WriteFile(providerPath, []byte("# local direct\npayload:\n  - '+.init.local'\n"), 0o644))

	cfgYAML := `# top comment
mode: rule
dns:
  enable: false
  enhanced-mode: fake-ip
  nameserver:
    - 223.5.5.5
  default-nameserver:
    - 223.5.5.5
hosts:
  nas.local: 192.168.1.2
rule-providers:
  local-direct:
    type: file
    behavior: domain
    format: yaml
    path: ./local-direct.yaml
rules:
  - RULE-SET,local-direct,DIRECT
  - MATCH,REJECT
`
	require.NoError(t, os.WriteFile(cfgPath, []byte(cfgYAML), 0o644))

	cfg, err := executor.ParseWithPath(cfgPath)
	require.NoError(t, err)
	executor.SetActiveConfigSource(cfgPath, []byte(cfgYAML))
	tunnel.UpdateProxies(cfg.Proxies, cfg.Providers)
	tunnel.UpdateRules(cfg.Rules, cfg.SubRules, cfg.RuleProviders)
	for _, rp := range cfg.RuleProviders {
		require.NoError(t, rp.Initial())
		if closer, ok := rp.(interface{ Close() error }); ok {
			defer closer.Close()
		}
	}

	h := router(false, "secret123", "", Cors{AllowOrigins: []string{"*"}})

	doReq := func(method, target string, body any) *testRecorder {
		var buf bytes.Buffer
		if body != nil {
			require.NoError(t, json.NewEncoder(&buf).Encode(body))
		}
		req, err := http.NewRequest(method, target, &buf)
		require.NoError(t, err)
		req.Header.Set("Authorization", "Bearer secret123")
		req.Header.Set("Content-Type", "application/json")
		rec := newTestRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// Unauthorized blocked
	reqNoAuth, err := http.NewRequest("GET", "/rules/raw", nil)
	require.NoError(t, err)
	recNoAuth := newTestRecorder()
	h.ServeHTTP(recNoAuth, reqNoAuth)
	require.Equal(t, 401, recNoAuth.Code)

	// GET /rules includes raw field
	rec := doReq("GET", "/rules", nil)
	require.Equal(t, 200, rec.Code)
	var rulesResp struct {
		Rules []Rule `json:"rules"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rulesResp))
	require.Len(t, rulesResp.Rules, 2)
	require.Equal(t, "RULE-SET,local-direct,DIRECT", rulesResp.Rules[0].Raw)

	// GET /rules/raw
	rec = doReq("GET", "/rules/raw", nil)
	require.Equal(t, 200, rec.Code)
	var rawResp executor.RawRulesState
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &rawResp))
	require.True(t, rawResp.Editable)
	require.True(t, rawResp.Persistable)
	require.Len(t, rawResp.Rules, 2)

	// POST /rules/insert
	rec = doReq("POST", "/rules/insert", map[string]any{
		"rule":        "DOMAIN,quick.example,DIRECT",
		"position":    "top",
		"deduplicate": true,
	})
	require.Equal(t, 200, rec.Code)

	// PUT /rules with invalid rule returns 400
	rec = doReq("PUT", "/rules", map[string]any{
		"rules": []string{"DOMAIN,x.com,NO_SUCH_PROXY"},
	})
	require.Equal(t, 400, rec.Code)

	// GET /providers/rules/local-direct/content
	rec = doReq("GET", "/providers/rules/local-direct/content", nil)
	require.Equal(t, 200, rec.Code)
	var provResp struct {
		Editable bool     `json:"editable"`
		Items    []string `json:"items"`
		Hash     string   `json:"hash"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &provResp))
	require.True(t, provResp.Editable)
	require.Equal(t, []string{"+.init.local"}, provResp.Items)

	// POST /providers/rules/local-direct/items
	rec = doReq("POST", "/providers/rules/local-direct/items", map[string]any{
		"items": []string{"+.added.local"},
	})
	require.Equal(t, 200, rec.Code)

	// PUT /providers/rules/local-direct/content with invalid domain returns 400
	rec = doReq("PUT", "/providers/rules/local-direct/content", map[string]any{
		"content": "payload:\n  - 'bad/domain'\n",
	})
	require.Equal(t, 400, rec.Code)

	// GET /dns/policies & POST /dns/policies/quick
	rec = doReq("GET", "/dns/policies", nil)
	require.Equal(t, 200, rec.Code)

	rec = doReq("POST", "/dns/policies/quick", map[string]any{
		"kind":    "fake-ip-filter",
		"pattern": "+.no-fakeip.local",
	})
	require.Equal(t, 200, rec.Code)

	// GET /dns/records
	rec = doReq("GET", "/dns/records", nil)
	require.Equal(t, 200, rec.Code)

	// Proxy group live CRUD: GET /group/raw, POST /group, PUT /group/{name}, DELETE /group/{name}
	rec = doReq("GET", "/group/raw", nil)
	require.Equal(t, 200, rec.Code)

	rec = doReq("POST", "/group", map[string]any{
		"group": map[string]any{
			"name":    "CustomGroup",
			"type":    "select",
			"proxies": []string{"DIRECT", "REJECT"},
		},
		"position": "top",
	})
	require.Equal(t, 200, rec.Code)
	_, exists := tunnel.Proxies()["CustomGroup"]
	require.True(t, exists)

	// Update group
	rec = doReq("PUT", "/group/CustomGroup", map[string]any{
		"group": map[string]any{
			"name":    "CustomGroup",
			"type":    "select",
			"proxies": []string{"REJECT", "DIRECT"},
		},
	})
	require.Equal(t, 200, rec.Code)

	// Reference CustomGroup in a rule, then verify DELETE is blocked
	rec = doReq("POST", "/rules/insert", map[string]any{
		"rule":     "DOMAIN,ref-check.local,CustomGroup",
		"position": "top",
	})
	require.Equal(t, 200, rec.Code)

	rec = doReq("DELETE", "/group/CustomGroup", nil)
	require.Equal(t, 400, rec.Code)

	// Remove referencing rule, then DELETE succeeds
	rec = doReq("PUT", "/rules", map[string]any{
		"rules": []string{"RULE-SET,local-direct,DIRECT", "MATCH,REJECT"},
	})
	require.Equal(t, 200, rec.Code)

	rec = doReq("DELETE", "/group/CustomGroup", nil)
	require.Equal(t, 200, rec.Code)
	_, exists = tunnel.Proxies()["CustomGroup"]
	require.False(t, exists)

	// Rule provider live CRUD: GET /providers/rules/raw, POST /providers/rules, DELETE /providers/rules/{name}
	rec = doReq("GET", "/providers/rules/raw", nil)
	require.Equal(t, 200, rec.Code)

	rec = doReq("POST", "/providers/rules", map[string]any{
		"name": "new-local-list",
		"provider": map[string]any{
			"type":     "file",
			"behavior": "domain",
			"format":   "text",
			"path":     "./new-local.list",
		},
	})
	require.Equal(t, 200, rec.Code)
	_, rpExists := tunnel.RuleProviders()["new-local-list"]
	require.True(t, rpExists)

	// Deleting a referenced rule-provider must fail with 400
	rec = doReq("DELETE", "/providers/rules/local-direct", nil)
	require.Equal(t, 400, rec.Code)

	// Deleting an unreferenced rule-provider succeeds
	rec = doReq("DELETE", "/providers/rules/new-local-list", nil)
	require.Equal(t, 200, rec.Code)
	_, rpExists = tunnel.RuleProviders()["new-local-list"]
	require.False(t, rpExists)

	// GET /rules/meta
	rec = doReq("GET", "/rules/meta", nil)
	require.Equal(t, 200, rec.Code)
	var metaResp struct {
		RuleTypes []string `json:"ruleTypes"`
		SubRules  []string `json:"subRules"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &metaResp))
	require.GreaterOrEqual(t, len(metaResp.RuleTypes), 36)

	// GET /geodata/geosite/match
	rec = doReq("GET", "/geodata/geosite/match?domain=example.com", nil)
	require.Equal(t, 200, rec.Code)

	// POST /connections/probe against a real local TCP listener
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	tcpPort := ln.Addr().(*net.TCPAddr).Port
	rec = doReq("POST", "/connections/probe", map[string]any{
		"ip":      "127.0.0.1",
		"port":    tcpPort,
		"proxies": []string{"DIRECT", "NON_EXISTENT"},
		"timeout": 2000,
	})
	require.Equal(t, 200, rec.Code)
	var probeResp struct {
		Results []connectionProbeResult `json:"results"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &probeResp))
	require.Len(t, probeResp.Results, 2)
	require.True(t, probeResp.Results[0].OK)
	require.False(t, probeResp.Results[1].OK)

	// Embed mode disables write routes
	SetEmbedMode(true)
	hEmbed := router(false, "secret123", "", Cors{AllowOrigins: []string{"*"}})
	reqEmbed, err := http.NewRequest("PUT", "/rules", bytes.NewBufferString(`{"rules":["MATCH,DIRECT"]}`))
	require.NoError(t, err)
	reqEmbed.Header.Set("Authorization", "Bearer secret123")
	recEmbed := newTestRecorder()
	hEmbed.ServeHTTP(recEmbed, reqEmbed)
	require.Equal(t, 405, recEmbed.Code)

	// Re-parse persisted config cleanly
	diskCfg, err := os.ReadFile(cfgPath)
	require.NoError(t, err)
	_, err = config.Parse(diskCfg)
	require.NoError(t, err)
}
