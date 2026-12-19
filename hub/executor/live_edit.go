package executor

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/metacubex/mihomo/component/profile"
	"github.com/metacubex/mihomo/component/resolver"
	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	R "github.com/metacubex/mihomo/rules"
	RB "github.com/metacubex/mihomo/rules/bundle"
	RP "github.com/metacubex/mihomo/rules/provider"
	"github.com/metacubex/mihomo/tunnel"
)

var (
	ErrConflict       = errors.New("configuration has changed concurrently; please reload and retry")
	ErrNotPersistable = errors.New("configuration cannot be persisted to local file")
	ErrValidation     = errors.New("validation failed")
)

var (
	editMux          sync.Mutex
	configSourceMux  sync.RWMutex
	activeConfigPath string
	activeRawBytes   []byte
	configSyncPath   string
)

// SetConfigSyncPath configures an optional secondary file path to mirror persisted config writes.
func SetConfigSyncPath(path string) {
	configSourceMux.Lock()
	configSyncPath = strings.TrimSpace(path)
	configSourceMux.Unlock()
}

// GetConfigSyncPath returns the currently configured config-sync-path value.
func GetConfigSyncPath() string {
	configSourceMux.RLock()
	p := configSyncPath
	configSourceMux.RUnlock()
	return p
}

// SetActiveConfigSource records the currently loaded configuration source for live editing.
func SetActiveConfigSource(path string, rawBytes []byte) {
	configSourceMux.Lock()
	defer configSourceMux.Unlock()

	if path != "" {
		activeConfigPath = C.Path.Resolve(path)
	} else {
		activeConfigPath = ""
	}
	if len(rawBytes) > 0 {
		activeRawBytes = append([]byte(nil), rawBytes...)
	} else {
		activeRawBytes = nil
	}
}

type RawRulesState struct {
	Rules       []string `json:"rules"`
	Editable    bool     `json:"editable"`
	Persistable bool     `json:"persistable"`
	Path        string   `json:"path,omitempty"`
	Hash        string   `json:"hash"`
	Reason      string   `json:"reason,omitempty"`
	Count       int      `json:"count"`
}

type InsertRuleRequest struct {
	Rule        string `json:"rule"`
	Position    string `json:"position"` // "top" | "before_index" | "before_match" | "bottom"
	Index       int    `json:"index"`
	Deduplicate bool   `json:"deduplicate"`
	Persist     *bool  `json:"persist"`
}

type InsertRuleResult struct {
	RawRulesState
	Inserted bool `json:"inserted"`
	Moved    bool `json:"moved"`
	Index    int  `json:"index"`
}

type DNSPoliciesState struct {
	config.DNSPoliciesSnapshot
	Editable    bool   `json:"editable"`
	Persistable bool   `json:"persistable"`
	Path        string `json:"path,omitempty"`
	Hash        string `json:"hash"`
	Reason      string `json:"reason,omitempty"`
}

type UpdateDNSPoliciesRequest struct {
	NameServerPolicy *[]config.NameServerPolicyEntry `json:"nameserverPolicy,omitempty"`
	FakeIPFilter     *[]string                       `json:"fakeIpFilter,omitempty"`
	Hosts            *[]config.HostEntry             `json:"hosts,omitempty"`
	Persist          *bool                           `json:"persist,omitempty"`
	ClearCache       *bool                           `json:"clearCache,omitempty"`
	Hash             string                          `json:"hash,omitempty"`
}

type QuickDNSPolicyRequest struct {
	Kind       string   `json:"kind"` // "nameserver-policy" | "fake-ip-filter" | "hosts"
	Pattern    string   `json:"pattern"`
	Values     []string `json:"values,omitempty"`
	Position   string   `json:"position,omitempty"` // "top" | "bottom"
	Replace    bool     `json:"replace"`
	Persist    *bool    `json:"persist,omitempty"`
	ClearCache *bool    `json:"clearCache,omitempty"`
}

func resolveConfigSyncPath(activePath string) string {
	syncPath := GetConfigSyncPath()
	if syncPath == "" {
		syncPath = strings.TrimSpace(os.Getenv("CONFIG_SYNC_PATH"))
	}
	if syncPath != "" {
		if !filepath.IsAbs(syncPath) && activePath != "" {
			syncPath = filepath.Join(filepath.Dir(activePath), syncPath)
		}
		syncPath = filepath.Clean(syncPath)
		if syncPath != filepath.Clean(activePath) {
			return syncPath
		}
		return ""
	}

	// Zero-config Nikki default: if active config is <dir>/run/config.yaml and <dir>/profiles/local.yaml exists, sync to it.
	if activePath != "" {
		runDir := filepath.Dir(filepath.Clean(activePath))
		if filepath.Base(runDir) == "run" {
			candidate := filepath.Join(filepath.Dir(runDir), "profiles", "local.yaml")
			if st, err := os.Stat(candidate); err == nil && !st.IsDir() {
				return candidate
			}
		}
	}
	return ""
}

func writeConfigWithSync(path string, data []byte) error {
	if err := config.AtomicWriteFile(path, data, 0o644); err != nil {
		return err
	}
	if syncPath := resolveConfigSyncPath(path); syncPath != "" && syncPath != path {
		_ = config.AtomicWriteFile(syncPath, data, 0o644)
	}
	return nil
}

func resolveConfigSource() (path string, buf []byte, persistable bool, reason string) {
	configSourceMux.RLock()
	cfgPath := activeConfigPath
	memBytes := append([]byte(nil), activeRawBytes...)
	configSourceMux.RUnlock()

	if cfgPath == "" {
		return "", memBytes, false, "configuration was loaded from memory/stdin and has no local file path"
	}
	defaultCfgPath := C.Path.Resolve(C.Path.Config())
	if cfgPath != defaultCfgPath && !C.Path.IsSafePath(cfgPath) {
		return cfgPath, memBytes, false, C.Path.ErrNotSafePath(cfgPath).Error()
	}

	diskBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		return cfgPath, memBytes, false, err.Error()
	}
	if config.IsAgeEncrypted(diskBytes) {
		return cfgPath, diskBytes, false, "configuration file is age-encrypted and cannot be overwritten in plaintext"
	}

	return cfgPath, diskBytes, true, ""
}

func formatRuleFallback(rule C.Rule) string {
	if rw, ok := rule.(C.RuleWrapper); ok {
		if raw := rw.Raw(); raw != "" {
			return raw
		}
		rule = rw.Unwrap()
	}
	tp := strings.ToUpper(rule.RuleType().String())
	if rule.RuleType() == C.MATCH {
		return "MATCH," + rule.Adapter()
	}
	if rule.Payload() == "" {
		return fmt.Sprintf("%s,%s", tp, rule.Adapter())
	}
	return fmt.Sprintf("%s,%s,%s", tp, rule.Payload(), rule.Adapter())
}

func currentLiveRawRules() []string {
	rawRules := tunnel.Rules()
	out := make([]string, 0, len(rawRules))
	for _, r := range rawRules {
		out = append(out, formatRuleFallback(r))
	}
	return out
}

func rulesStateHash(fileBuf []byte, persistable bool, rules []string) string {
	if persistable && len(fileBuf) > 0 {
		return config.ContentHash(fileBuf)
	}
	return config.ContentHash([]byte(strings.Join(rules, "\n")))
}

// GetRawRules returns the live raw rule list along with edit/persist metadata.
func GetRawRules() *RawRulesState {
	editMux.Lock()
	defer editMux.Unlock()

	path, buf, persistable, reason := resolveConfigSource()
	rules := currentLiveRawRules()
	return &RawRulesState{
		Rules:       rules,
		Editable:    true,
		Persistable: persistable,
		Path:        path,
		Hash:        rulesStateHash(buf, persistable, rules),
		Reason:      reason,
		Count:       len(rules),
	}
}

func updateLiveRulesLocked(rules []string, persist bool, expectedHash string) (*RawRulesState, error) {
	path, fileBuf, persistable, reason := resolveConfigSource()
	curRules := currentLiveRawRules()
	curHash := rulesStateHash(fileBuf, persistable, curRules)

	if expectedHash != "" && expectedHash != curHash {
		return nil, ErrConflict
	}
	if persist && !persistable {
		return nil, fmt.Errorf("%w: %s", ErrNotPersistable, reason)
	}

	cleaned := make([]string, 0, len(rules))
	for _, r := range rules {
		r = strings.TrimSpace(r)
		if r != "" {
			cleaned = append(cleaned, r)
		}
	}

	proxies := tunnel.Proxies()
	ruleProviders := tunnel.RuleProviders()
	subRules := tunnel.SubRules()

	parsedRules, err := config.ParseRules(cleaned, proxies, ruleProviders, subRules, "rules")
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	var newFileBuf []byte
	if persist {
		newFileBuf, err = config.PatchYAMLRules(fileBuf, cleaned)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrValidation, err)
		}
		if err = writeConfigWithSync(path, newFileBuf); err != nil {
			return nil, err
		}
		configSourceMux.Lock()
		activeRawBytes = append([]byte(nil), newFileBuf...)
		configSourceMux.Unlock()
	} else {
		configSourceMux.Lock()
		if len(activeRawBytes) > 0 && !config.IsAgeEncrypted(activeRawBytes) {
			if patched, patchErr := config.PatchYAMLRules(activeRawBytes, cleaned); patchErr == nil {
				activeRawBytes = patched
			}
		}
		configSourceMux.Unlock()
	}

	tunnel.UpdateRules(parsedRules, subRules, ruleProviders)

	newHash := rulesStateHash(newFileBuf, persist, cleaned)
	if !persist {
		newHash = rulesStateHash(fileBuf, persistable, cleaned)
	}
	return &RawRulesState{
		Rules:       cleaned,
		Editable:    true,
		Persistable: persistable,
		Path:        path,
		Hash:        newHash,
		Reason:      reason,
		Count:       len(cleaned),
	}, nil
}

// UpdateLiveRules validates, optionally persists to config.yaml, and hot-applies the full rules list.
func UpdateLiveRules(rules []string, persist bool, expectedHash string) (*RawRulesState, error) {
	editMux.Lock()
	defer editMux.Unlock()
	return updateLiveRulesLocked(rules, persist, expectedHash)
}

// InsertLiveRule atomically inserts (or promotes when deduplicating) a single rule and hot-applies it.
func InsertLiveRule(req InsertRuleRequest) (*InsertRuleResult, error) {
	editMux.Lock()
	defer editMux.Unlock()

	rule := strings.TrimSpace(req.Rule)
	if rule == "" {
		return nil, fmt.Errorf("%w: rule cannot be empty", ErrValidation)
	}

	persist := true
	if req.Persist != nil {
		persist = *req.Persist
	}

	curRules := currentLiveRawRules()
	targetIdx := 0

	switch strings.ToLower(strings.TrimSpace(req.Position)) {
	case "", "top":
		targetIdx = 0
	case "bottom":
		targetIdx = len(curRules)
	case "before_match":
		targetIdx = len(curRules)
		for i, r := range curRules {
			if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(r)), "MATCH,") {
				targetIdx = i
				break
			}
		}
	case "before_index":
		targetIdx = req.Index
		if targetIdx < 0 {
			targetIdx = 0
		}
		if targetIdx > len(curRules) {
			targetIdx = len(curRules)
		}
	default:
		return nil, fmt.Errorf("%w: unsupported position %q", ErrValidation, req.Position)
	}

	moved := false
	existingIdx := -1
	if req.Deduplicate {
		for i, r := range curRules {
			if strings.TrimSpace(r) == rule {
				existingIdx = i
				break
			}
		}
	}

	if existingIdx >= 0 {
		// Already at target position (or adjacent no-op)
		if existingIdx == targetIdx || (existingIdx+1 == targetIdx) {
			path, fileBuf, persistable, reason := resolveConfigSource()
			return &InsertRuleResult{
				RawRulesState: RawRulesState{
					Rules:       curRules,
					Editable:    true,
					Persistable: persistable,
					Path:        path,
					Hash:        rulesStateHash(fileBuf, persistable, curRules),
					Reason:      reason,
					Count:       len(curRules),
				},
				Inserted: false,
				Moved:    false,
				Index:    existingIdx,
			}, nil
		}
		// Remove existing duplicate and adjust target index
		curRules = append(curRules[:existingIdx], curRules[existingIdx+1:]...)
		if existingIdx < targetIdx {
			targetIdx--
		}
		moved = true
	}

	nextRules := make([]string, 0, len(curRules)+1)
	nextRules = append(nextRules, curRules[:targetIdx]...)
	nextRules = append(nextRules, rule)
	nextRules = append(nextRules, curRules[targetIdx:]...)

	state, err := updateLiveRulesLocked(nextRules, persist, "")
	if err != nil {
		return nil, err
	}

	return &InsertRuleResult{
		RawRulesState: *state,
		Inserted:      !moved,
		Moved:         moved,
		Index:         targetIdx,
	}, nil
}

func loadBaseConfigBytes() (path string, baseBytes []byte, persistable bool, reason string, err error) {
	path, buf, persistable, reason := resolveConfigSource()
	if len(buf) == 0 {
		return path, nil, persistable, reason, errors.New("active raw configuration is unavailable")
	}
	return path, buf, persistable, reason, nil
}

// GetDNSPolicies returns the current DNS policies (nameserver-policy, fake-ip-filter, hosts) and metadata.
func GetDNSPolicies() (*DNSPoliciesState, error) {
	editMux.Lock()
	defer editMux.Unlock()

	path, baseBytes, persistable, reason, err := loadBaseConfigBytes()
	if err != nil {
		return nil, err
	}

	rawCfg, err := config.UnmarshalRawConfig(baseBytes)
	if err != nil {
		return nil, err
	}

	snap := config.ExtractDNSPolicies(baseBytes, rawCfg)
	return &DNSPoliciesState{
		DNSPoliciesSnapshot: snap,
		Editable:            true,
		Persistable:         persistable,
		Path:                path,
		Hash:                config.ContentHash(baseBytes),
		Reason:              reason,
	}, nil
}

func sanitizeNameServerPolicyEntries(entries []config.NameServerPolicyEntry) ([]config.NameServerPolicyEntry, error) {
	out := make([]config.NameServerPolicyEntry, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for i, e := range entries {
		pattern := strings.TrimSpace(e.Pattern)
		if pattern == "" {
			return nil, fmt.Errorf("nameserver-policy[%d]: pattern cannot be empty", i)
		}
		if _, dup := seen[pattern]; dup {
			return nil, fmt.Errorf("nameserver-policy[%d]: duplicate pattern %q", i, pattern)
		}
		servers := make([]string, 0, len(e.Servers))
		for _, s := range e.Servers {
			s = strings.TrimSpace(s)
			if s != "" {
				servers = append(servers, s)
			}
		}
		if len(servers) == 0 {
			return nil, fmt.Errorf("nameserver-policy[%d] [%s]: servers cannot be empty", i, pattern)
		}
		seen[pattern] = struct{}{}
		out = append(out, config.NameServerPolicyEntry{Pattern: pattern, Servers: servers})
	}
	return out, nil
}

func sanitizeHostEntries(entries []config.HostEntry) ([]config.HostEntry, error) {
	out := make([]config.HostEntry, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for i, e := range entries {
		domain := strings.TrimSpace(e.Domain)
		if domain == "" {
			return nil, fmt.Errorf("hosts[%d]: domain cannot be empty", i)
		}
		if _, dup := seen[domain]; dup {
			return nil, fmt.Errorf("hosts[%d]: duplicate domain %q", i, domain)
		}
		vals := make([]string, 0, len(e.Values))
		for _, v := range e.Values {
			v = strings.TrimSpace(v)
			if v != "" {
				vals = append(vals, v)
			}
		}
		if len(vals) == 0 {
			return nil, fmt.Errorf("hosts[%d] [%s]: values cannot be empty", i, domain)
		}
		seen[domain] = struct{}{}
		out = append(out, config.HostEntry{Domain: domain, Values: vals})
	}
	return out, nil
}

func sanitizeStringSlice(list []string) []string {
	out := make([]string, 0, len(list))
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func updateDNSPoliciesLocked(req UpdateDNSPoliciesRequest) (*DNSPoliciesState, error) {
	path, baseBytes, persistable, reason, err := loadBaseConfigBytes()
	if err != nil {
		return nil, err
	}

	curHash := config.ContentHash(baseBytes)
	if req.Hash != "" && req.Hash != curHash {
		return nil, ErrConflict
	}

	persist := true
	if req.Persist != nil {
		persist = *req.Persist
	}
	if persist && !persistable {
		return nil, fmt.Errorf("%w: %s", ErrNotPersistable, reason)
	}

	clearCache := true
	if req.ClearCache != nil {
		clearCache = *req.ClearCache
	}

	rawCfg, err := config.UnmarshalRawConfig(baseBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	var patch config.DNSPolicyPatch

	if req.NameServerPolicy != nil {
		cleanNSP, err := sanitizeNameServerPolicyEntries(*req.NameServerPolicy)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrValidation, err)
		}
		rawCfg.DNS.NameServerPolicy = config.BuildOrderedNameServerPolicy(cleanNSP)
		patch.NameServerPolicy = &cleanNSP
	}

	if req.FakeIPFilter != nil {
		cleanFilter := sanitizeStringSlice(*req.FakeIPFilter)
		rawCfg.DNS.FakeIPFilter = cleanFilter
		patch.FakeIPFilter = &cleanFilter
	}

	if req.Hosts != nil {
		cleanHosts, err := sanitizeHostEntries(*req.Hosts)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrValidation, err)
		}
		rawCfg.Hosts = config.BuildHostsMap(cleanHosts)
		patch.Hosts = &cleanHosts
	}

	// Validate parsed hosts & DNS strictly before persisting or applying
	newHosts, err := config.ParseHosts(rawCfg)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	config.ParseIPV6(rawCfg)
	ruleProviders := tunnel.RuleProviders()
	var newDNS *config.DNS
	if req.NameServerPolicy != nil || req.FakeIPFilter != nil {
		newDNS, err = config.ParseDNS(rawCfg, ruleProviders)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrValidation, err)
		}
	}

	var nextBytes []byte
	if persist {
		nextBytes, err = config.PatchYAMLDNSPolicies(baseBytes, patch)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrValidation, err)
		}
		if err = writeConfigWithSync(path, nextBytes); err != nil {
			return nil, err
		}
		configSourceMux.Lock()
		activeRawBytes = append([]byte(nil), nextBytes...)
		configSourceMux.Unlock()
	} else {
		if !config.IsAgeEncrypted(baseBytes) {
			if patched, patchErr := config.PatchYAMLDNSPolicies(baseBytes, patch); patchErr == nil {
				nextBytes = patched
				configSourceMux.Lock()
				activeRawBytes = append([]byte(nil), patched...)
				configSourceMux.Unlock()
			}
		}
		if len(nextBytes) == 0 {
			nextBytes = baseBytes
		}
	}

	// Hot-apply only Hosts and DNS without disrupting proxies, listeners, or TUN
	mux.Lock()
	if req.Hosts != nil {
		updateHosts(newHosts)
	}
	if newDNS != nil && newDNS.Enable {
		updateDNS(newDNS, !resolver.DisableIPv6)
	}
	if clearCache {
		resolver.ClearCache()
	}
	mux.Unlock()

	snap := config.ExtractDNSPolicies(nextBytes, rawCfg)
	return &DNSPoliciesState{
		DNSPoliciesSnapshot: snap,
		Editable:            true,
		Persistable:         persistable,
		Path:                path,
		Hash:                config.ContentHash(nextBytes),
		Reason:              reason,
	}, nil
}

// UpdateDNSPolicies validates, persists, and hot-applies DNS policy changes.
func UpdateDNSPolicies(req UpdateDNSPoliciesRequest) (*DNSPoliciesState, error) {
	editMux.Lock()
	defer editMux.Unlock()
	return updateDNSPoliciesLocked(req)
}

// QuickAddDNSPolicy atomically inserts or updates a single DNS policy entry (nameserver-policy / fake-ip-filter / hosts).
func QuickAddDNSPolicy(req QuickDNSPolicyRequest) (*DNSPoliciesState, error) {
	editMux.Lock()
	defer editMux.Unlock()

	_, baseBytes, _, _, err := loadBaseConfigBytes()
	if err != nil {
		return nil, err
	}
	rawCfg, err := config.UnmarshalRawConfig(baseBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	snap := config.ExtractDNSPolicies(baseBytes, rawCfg)
	pattern := strings.TrimSpace(req.Pattern)
	if pattern == "" {
		return nil, fmt.Errorf("%w: pattern/domain cannot be empty", ErrValidation)
	}

	updateReq := UpdateDNSPoliciesRequest{
		Persist:    req.Persist,
		ClearCache: req.ClearCache,
	}

	pos := strings.ToLower(strings.TrimSpace(req.Position))
	switch strings.ToLower(strings.TrimSpace(req.Kind)) {
	case "nameserver-policy":
		vals := sanitizeStringSlice(req.Values)
		if len(vals) == 0 {
			return nil, fmt.Errorf("%w: nameservers cannot be empty", ErrValidation)
		}
		entries := append([]config.NameServerPolicyEntry(nil), snap.NameServerPolicy...)
		idx := -1
		for i, e := range entries {
			if e.Pattern == pattern {
				idx = i
				break
			}
		}
		entry := config.NameServerPolicyEntry{Pattern: pattern, Servers: vals}
		if idx >= 0 {
			if !req.Replace {
				return nil, fmt.Errorf("%w: nameserver-policy for %q already exists", ErrValidation, pattern)
			}
			entries = append(entries[:idx], entries[idx+1:]...)
		}
		if pos == "bottom" {
			entries = append(entries, entry)
		} else {
			entries = append([]config.NameServerPolicyEntry{entry}, entries...)
		}
		updateReq.NameServerPolicy = &entries

	case "fake-ip-filter":
		list := append([]string(nil), snap.FakeIPFilter...)
		exists := false
		for _, item := range list {
			if item == pattern {
				exists = true
				break
			}
		}
		if !exists {
			if pos == "top" {
				list = append([]string{pattern}, list...)
			} else {
				list = append(list, pattern)
			}
		}
		updateReq.FakeIPFilter = &list

	case "hosts":
		vals := sanitizeStringSlice(req.Values)
		if len(vals) == 0 {
			return nil, fmt.Errorf("%w: host values cannot be empty", ErrValidation)
		}
		entries := append([]config.HostEntry(nil), snap.Hosts...)
		idx := -1
		for i, e := range entries {
			if e.Domain == pattern {
				idx = i
				break
			}
		}
		entry := config.HostEntry{Domain: pattern, Values: vals}
		if idx >= 0 {
			if !req.Replace {
				return nil, fmt.Errorf("%w: host entry for %q already exists", ErrValidation, pattern)
			}
			entries[idx] = entry
		} else if pos == "top" {
			entries = append([]config.HostEntry{entry}, entries...)
		} else {
			entries = append(entries, entry)
		}
		updateReq.Hosts = &entries

	default:
		return nil, fmt.Errorf("%w: unsupported dns policy kind %q", ErrValidation, req.Kind)
	}

	return updateDNSPoliciesLocked(updateReq)
}

type RawProxyGroupsState struct {
	Groups             []map[string]any `json:"groups"`
	AvailableProxies   []string         `json:"availableProxies"`
	AvailableProviders []string         `json:"availableProviders"`
	Editable           bool             `json:"editable"`
	Persistable        bool             `json:"persistable"`
	Path               string           `json:"path,omitempty"`
	Hash               string           `json:"hash"`
	Reason             string           `json:"reason,omitempty"`
}

type SaveProxyGroupRequest struct {
	Group    map[string]any `json:"group"`
	Position string         `json:"position,omitempty"` // "top" | "bottom"
	Persist  *bool          `json:"persist,omitempty"`
	Hash     string         `json:"hash,omitempty"`
}

func buildRawProxyGroupsState(path string, baseBytes []byte, persistable bool, reason string, rawCfg *config.RawConfig) *RawProxyGroupsState {
	groups := rawCfg.ProxyGroup
	if groups == nil {
		groups = []map[string]any{}
	}

	availableProxies := []string{"DIRECT", "REJECT", "REJECT-DROP", "PASS"}
	seen := map[string]struct{}{
		"DIRECT":      {},
		"REJECT":      {},
		"REJECT-DROP": {},
		"PASS":        {},
	}
	for _, g := range groups {
		if name, ok := g["name"].(string); ok && name != "" {
			if _, dup := seen[name]; !dup {
				seen[name] = struct{}{}
				availableProxies = append(availableProxies, name)
			}
		}
	}
	for _, p := range rawCfg.Proxy {
		if name, ok := p["name"].(string); ok && name != "" {
			if _, dup := seen[name]; !dup {
				seen[name] = struct{}{}
				availableProxies = append(availableProxies, name)
			}
		}
	}

	availableProviders := make([]string, 0, len(rawCfg.ProxyProvider))
	for name := range rawCfg.ProxyProvider {
		availableProviders = append(availableProviders, name)
	}
	sort.Strings(availableProviders)

	return &RawProxyGroupsState{
		Groups:             groups,
		AvailableProxies:   availableProxies,
		AvailableProviders: availableProviders,
		Editable:           true,
		Persistable:        persistable,
		Path:               path,
		Hash:               config.ContentHash(baseBytes),
		Reason:             reason,
	}
}

// GetRawProxyGroups returns the current proxy-groups definitions and metadata.
func GetRawProxyGroups() (*RawProxyGroupsState, error) {
	editMux.Lock()
	defer editMux.Unlock()

	path, baseBytes, persistable, reason, err := loadBaseConfigBytes()
	if err != nil {
		return nil, err
	}
	rawCfg, err := config.UnmarshalRawConfig(baseBytes)
	if err != nil {
		return nil, err
	}
	return buildRawProxyGroupsState(path, baseBytes, persistable, reason, rawCfg), nil
}

func applyProxyGroupsLocked(nextGroups []map[string]any, persist bool, expectedHash string) (*RawProxyGroupsState, error) {
	path, baseBytes, persistable, reason, err := loadBaseConfigBytes()
	if err != nil {
		return nil, err
	}
	if expectedHash != "" && expectedHash != config.ContentHash(baseBytes) {
		return nil, ErrConflict
	}
	if persist && !persistable {
		return nil, fmt.Errorf("%w: %s", ErrNotPersistable, reason)
	}

	rawCfg, err := config.UnmarshalRawConfig(baseBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrValidation, err)
	}
	rawCfg.ProxyGroup = nextGroups

	// Validate proxies, proxy-groups (DAG cycle check, member existence), and verify all active rules still resolve
	newProxies, newProviders, err := config.ParseProxies(rawCfg)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	curRules := currentLiveRawRules()
	ruleProviders := tunnel.RuleProviders()
	subRules := tunnel.SubRules()
	if _, err := config.ParseRules(curRules, newProxies, ruleProviders, subRules, "rules"); err != nil {
		return nil, fmt.Errorf("%w: active rules reference missing proxy group: %v", ErrValidation, err)
	}

	var nextBytes []byte
	if persist {
		nextBytes, err = config.PatchYAMLProxyGroups(baseBytes, nextGroups)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrValidation, err)
		}
		if err = writeConfigWithSync(path, nextBytes); err != nil {
			return nil, err
		}
		configSourceMux.Lock()
		activeRawBytes = append([]byte(nil), nextBytes...)
		configSourceMux.Unlock()
	} else {
		if !config.IsAgeEncrypted(baseBytes) {
			if patched, patchErr := config.PatchYAMLProxyGroups(baseBytes, nextGroups); patchErr == nil {
				nextBytes = patched
				configSourceMux.Lock()
				activeRawBytes = append([]byte(nil), patched...)
				configSourceMux.Unlock()
			}
		}
		if len(nextBytes) == 0 {
			nextBytes = baseBytes
		}
	}

	// Initialize providers and preserve saved selector choices before swapping live proxies
	loadProvider(newProviders)
	if profile.StoreSelected.Load() {
		patchSelectGroup(newProxies)
	}

	mux.Lock()
	updateProxies(newProxies, newProviders)
	mux.Unlock()

	return buildRawProxyGroupsState(path, nextBytes, persistable, reason, rawCfg), nil
}

// CreateLiveProxyGroup adds a new proxy group, persists it, and hot-applies it.
func CreateLiveProxyGroup(req SaveProxyGroupRequest) (*RawProxyGroupsState, error) {
	editMux.Lock()
	defer editMux.Unlock()

	if len(req.Group) == 0 {
		return nil, fmt.Errorf("%w: proxy group payload cannot be empty", ErrValidation)
	}
	name, _ := req.Group["name"].(string)
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, fmt.Errorf("%w: proxy group name is required", ErrValidation)
	}
	req.Group["name"] = name

	_, baseBytes, _, _, err := loadBaseConfigBytes()
	if err != nil {
		return nil, err
	}
	rawCfg, err := config.UnmarshalRawConfig(baseBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	for _, existing := range rawCfg.ProxyGroup {
		if n, _ := existing["name"].(string); n == name {
			return nil, fmt.Errorf("%w: proxy group %q already exists", ErrValidation, name)
		}
	}

	persist := true
	if req.Persist != nil {
		persist = *req.Persist
	}

	nextGroups := make([]map[string]any, 0, len(rawCfg.ProxyGroup)+1)
	if strings.EqualFold(strings.TrimSpace(req.Position), "top") {
		nextGroups = append(nextGroups, req.Group)
		nextGroups = append(nextGroups, rawCfg.ProxyGroup...)
	} else {
		nextGroups = append(nextGroups, rawCfg.ProxyGroup...)
		nextGroups = append(nextGroups, req.Group)
	}

	return applyProxyGroupsLocked(nextGroups, persist, req.Hash)
}

// UpdateLiveProxyGroup updates an existing proxy group by name, persists it, and hot-applies it.
func UpdateLiveProxyGroup(targetName string, req SaveProxyGroupRequest) (*RawProxyGroupsState, error) {
	editMux.Lock()
	defer editMux.Unlock()

	if len(req.Group) == 0 {
		return nil, fmt.Errorf("%w: proxy group payload cannot be empty", ErrValidation)
	}
	newName, _ := req.Group["name"].(string)
	newName = strings.TrimSpace(newName)
	if newName == "" {
		newName = targetName
	}
	req.Group["name"] = newName

	_, baseBytes, _, _, err := loadBaseConfigBytes()
	if err != nil {
		return nil, err
	}
	rawCfg, err := config.UnmarshalRawConfig(baseBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	idx := -1
	for i, existing := range rawCfg.ProxyGroup {
		if n, _ := existing["name"].(string); n == targetName {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("%w: proxy group %q not found in config", ErrValidation, targetName)
	}

	nextGroups := append([]map[string]any(nil), rawCfg.ProxyGroup...)
	nextGroups[idx] = req.Group

	persist := true
	if req.Persist != nil {
		persist = *req.Persist
	}

	return applyProxyGroupsLocked(nextGroups, persist, req.Hash)
}

// DeleteLiveProxyGroup deletes a proxy group if no active rules or other groups reference it.
func DeleteLiveProxyGroup(targetName string, persist bool) (*RawProxyGroupsState, error) {
	editMux.Lock()
	defer editMux.Unlock()

	if targetName == "GLOBAL" {
		return nil, fmt.Errorf("%w: built-in GLOBAL group cannot be deleted", ErrValidation)
	}

	_, baseBytes, _, _, err := loadBaseConfigBytes()
	if err != nil {
		return nil, err
	}
	rawCfg, err := config.UnmarshalRawConfig(baseBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	idx := -1
	for i, existing := range rawCfg.ProxyGroup {
		if n, _ := existing["name"].(string); n == targetName {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("%w: proxy group %q not found in config", ErrValidation, targetName)
	}

	nextGroups := make([]map[string]any, 0, len(rawCfg.ProxyGroup)-1)
	nextGroups = append(nextGroups, rawCfg.ProxyGroup[:idx]...)
	nextGroups = append(nextGroups, rawCfg.ProxyGroup[idx+1:]...)

	return applyProxyGroupsLocked(nextGroups, persist, "")
}

type RawRuleProvidersState struct {
	Providers   map[string]map[string]any `json:"providers"`
	Editable    bool                      `json:"editable"`
	Persistable bool                      `json:"persistable"`
	Path        string                    `json:"path,omitempty"`
	Hash        string                    `json:"hash"`
	Reason      string                    `json:"reason,omitempty"`
}

type CreateRuleProviderRequest struct {
	Name     string         `json:"name"`
	Provider map[string]any `json:"provider"`
	Persist  *bool          `json:"persist,omitempty"`
	Hash     string         `json:"hash,omitempty"`
}

// GetRawRuleProviders returns the raw rule-providers definitions from the active config.
func GetRawRuleProviders() (*RawRuleProvidersState, error) {
	editMux.Lock()
	defer editMux.Unlock()

	path, baseBytes, persistable, reason, err := loadBaseConfigBytes()
	if err != nil {
		return nil, err
	}
	rawCfg, err := config.UnmarshalRawConfig(baseBytes)
	if err != nil {
		return nil, err
	}
	provs := rawCfg.RuleProvider
	if provs == nil {
		provs = map[string]map[string]any{}
	}
	return &RawRuleProvidersState{
		Providers:   provs,
		Editable:    true,
		Persistable: persistable,
		Path:        path,
		Hash:        config.ContentHash(baseBytes),
		Reason:      reason,
	}, nil
}

// CreateLiveRuleProvider creates a new rule-provider, initializes it, persists to config.yaml, and hot-applies it.
func CreateLiveRuleProvider(req CreateRuleProviderRequest) (*RawRuleProvidersState, error) {
	editMux.Lock()
	defer editMux.Unlock()

	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, fmt.Errorf("%w: rule-provider name is required", ErrValidation)
	}
	if len(req.Provider) == 0 {
		return nil, fmt.Errorf("%w: rule-provider definition cannot be empty", ErrValidation)
	}

	path, baseBytes, persistable, reason, err := loadBaseConfigBytes()
	if err != nil {
		return nil, err
	}
	if req.Hash != "" && req.Hash != config.ContentHash(baseBytes) {
		return nil, ErrConflict
	}

	persist := true
	if req.Persist != nil {
		persist = *req.Persist
	}
	if persist && !persistable {
		return nil, fmt.Errorf("%w: %s", ErrNotPersistable, reason)
	}

	rawCfg, err := config.UnmarshalRawConfig(baseBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrValidation, err)
	}
	if rawCfg.RuleProvider == nil {
		rawCfg.RuleProvider = map[string]map[string]any{}
	}
	if _, exists := rawCfg.RuleProvider[name]; exists {
		return nil, fmt.Errorf("%w: rule-provider %q already exists", ErrValidation, name)
	}
	if _, exists := tunnel.RuleProviders()[name]; exists {
		return nil, fmt.Errorf("%w: rule-provider %q already exists", ErrValidation, name)
	}

	// Parse & validate the new rule provider first
	RP.SetTunnel(tunnel.Tunnel)
	newRP, err := RP.ParseRuleProvider(name, req.Provider, R.ParseRule, RB.MakeBundleFile)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	// If it's a local file provider whose file doesn't exist yet, initialize an empty valid file on disk
	if tp, _ := req.Provider["type"].(string); strings.EqualFold(tp, "file") {
		if rawPath, _ := req.Provider["path"].(string); rawPath != "" {
			resolved := C.Path.Resolve(rawPath)
			if C.Path.IsSafePath(resolved) {
				if _, statErr := os.Stat(resolved); os.IsNotExist(statErr) {
					fmtStr, _ := req.Provider["format"].(string)
					var initContent []byte
					if strings.EqualFold(fmtStr, "mrs") {
						initContent, err = RP.EncodeEmptyMrs(newRP.Behavior())
						if err != nil {
							return nil, fmt.Errorf("%w: cannot initialize empty mrs for behavior %s: %v", ErrValidation, newRP.Behavior().String(), err)
						}
					} else if fmtStr == "" || strings.EqualFold(fmtStr, "yaml") {
						initContent = []byte("payload: []\n")
					} else {
						initContent = []byte("")
					}
					if writeErr := config.AtomicWriteFile(resolved, initContent, 0o644); writeErr != nil {
						return nil, writeErr
					}
				}
			}
		}
	}

	if err := newRP.Initial(); err != nil {
		if closer, ok := newRP.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
		return nil, fmt.Errorf("%w: initial rule-provider %q failed: %v", ErrValidation, name, err)
	}

	nextRawProviders := make(map[string]map[string]any, len(rawCfg.RuleProvider)+1)
	for k, v := range rawCfg.RuleProvider {
		nextRawProviders[k] = v
	}
	nextRawProviders[name] = req.Provider

	var nextBytes []byte
	if persist {
		nextBytes, err = config.PatchYAMLRuleProviders(baseBytes, nextRawProviders)
		if err != nil {
			if closer, ok := newRP.(interface{ Close() error }); ok {
				_ = closer.Close()
			}
			return nil, fmt.Errorf("%w: %v", ErrValidation, err)
		}
		if err = writeConfigWithSync(path, nextBytes); err != nil {
			if closer, ok := newRP.(interface{ Close() error }); ok {
				_ = closer.Close()
			}
			return nil, err
		}
		configSourceMux.Lock()
		activeRawBytes = append([]byte(nil), nextBytes...)
		configSourceMux.Unlock()
	} else {
		nextBytes = baseBytes
	}

	curProviders := tunnel.RuleProviders()
	nextProviders := make(map[string]P.RuleProvider, len(curProviders)+1)
	for k, v := range curProviders {
		nextProviders[k] = v
	}
	nextProviders[name] = newRP

	tunnel.UpdateRules(tunnel.Rules(), tunnel.SubRules(), nextProviders)

	return &RawRuleProvidersState{
		Providers:   nextRawProviders,
		Editable:    true,
		Persistable: persistable,
		Path:        path,
		Hash:        config.ContentHash(nextBytes),
		Reason:      reason,
	}, nil
}

// DeleteLiveRuleProvider removes an unreferenced rule-provider, persists to config.yaml, and hot-applies it.
func DeleteLiveRuleProvider(name string, persist bool) (*RawRuleProvidersState, error) {
	editMux.Lock()
	defer editMux.Unlock()

	path, baseBytes, persistable, reason, err := loadBaseConfigBytes()
	if err != nil {
		return nil, err
	}
	if persist && !persistable {
		return nil, fmt.Errorf("%w: %s", ErrNotPersistable, reason)
	}

	rawCfg, err := config.UnmarshalRawConfig(baseBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrValidation, err)
	}

	curProviders := tunnel.RuleProviders()
	oldRP, existsInMem := curProviders[name]
	_, existsInCfg := rawCfg.RuleProvider[name]
	if !existsInMem && !existsInCfg {
		return nil, fmt.Errorf("%w: rule-provider %q not found", ErrValidation, name)
	}

	// Ensure no active rule or sub-rule still references this rule-provider
	for i, r := range tunnel.Rules() {
		for _, pn := range r.ProviderNames() {
			if pn == name {
				return nil, fmt.Errorf("%w: rule[%d] still references rule-provider %q", ErrValidation, i+1, name)
			}
		}
	}
	for srName, srList := range tunnel.SubRules() {
		for i, r := range srList {
			for _, pn := range r.ProviderNames() {
				if pn == name {
					return nil, fmt.Errorf("%w: sub-rule[%s][%d] still references rule-provider %q", ErrValidation, srName, i+1, name)
				}
			}
		}
	}

	nextProviders := make(map[string]P.RuleProvider, len(curProviders))
	for k, v := range curProviders {
		if k != name {
			nextProviders[k] = v
		}
	}

	// Also verify DNS config doesn't reference rule-set:<name>
	config.ParseIPV6(rawCfg)
	if _, err := config.ParseDNS(rawCfg, nextProviders); err != nil {
		return nil, fmt.Errorf("%w: DNS configuration still references rule-provider %q: %v", ErrValidation, name, err)
	}

	nextRawProviders := make(map[string]map[string]any, len(rawCfg.RuleProvider))
	for k, v := range rawCfg.RuleProvider {
		if k != name {
			nextRawProviders[k] = v
		}
	}

	var nextBytes []byte
	if persist {
		nextBytes, err = config.PatchYAMLRuleProviders(baseBytes, nextRawProviders)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrValidation, err)
		}
		if err = writeConfigWithSync(path, nextBytes); err != nil {
			return nil, err
		}
		configSourceMux.Lock()
		activeRawBytes = append([]byte(nil), nextBytes...)
		configSourceMux.Unlock()
	} else {
		nextBytes = baseBytes
	}

	tunnel.UpdateRules(tunnel.Rules(), tunnel.SubRules(), nextProviders)
	if oldRP != nil {
		if closer, ok := oldRP.(interface{ Close() error }); ok {
			_ = closer.Close()
		}
	}

	return &RawRuleProvidersState{
		Providers:   nextRawProviders,
		Editable:    true,
		Persistable: persistable,
		Path:        path,
		Hash:        config.ContentHash(nextBytes),
		Reason:      reason,
	}, nil
}
