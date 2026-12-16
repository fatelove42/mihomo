package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/metacubex/mihomo/common/orderedmap"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/age"
	"go.yaml.in/yaml/v3"
)

type NameServerPolicyEntry struct {
	Pattern string   `json:"pattern" yaml:"pattern"`
	Servers []string `json:"servers" yaml:"servers"`
}

type HostEntry struct {
	Domain string   `json:"domain" yaml:"domain"`
	Values []string `json:"values" yaml:"values"`
}

type DNSPoliciesSnapshot struct {
	DNSEnabled       bool                    `json:"dnsEnabled"`
	EnhancedMode     string                  `json:"enhancedMode"`
	UseHosts         bool                    `json:"useHosts"`
	FakeIPFilterMode string                  `json:"fakeIpFilterMode"`
	NameServerPolicy []NameServerPolicyEntry `json:"nameserverPolicy"`
	FakeIPFilter     []string                `json:"fakeIpFilter"`
	Hosts            []HostEntry             `json:"hosts"`
	AvailableServers []string                `json:"availableServers"`
}

type DNSPolicyPatch struct {
	NameServerPolicy *[]NameServerPolicyEntry
	FakeIPFilter     *[]string
	Hosts            *[]HostEntry
}

func IsAgeEncrypted(data []byte) bool {
	return strings.HasPrefix(string(data), age.FileHeader)
}

func ContentHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func AtomicWriteFile(path string, data []byte, defaultPerm os.FileMode) error {
	dir := filepath.Dir(path)
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}

	perm := defaultPerm
	if info, err := os.Stat(path); err == nil {
		perm = info.Mode().Perm()
	}

	tmp, err := os.CreateTemp(dir, ".mihomo-edit-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}

	if err = os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

type nodeComments struct {
	head string
	line string
	foot string
}

func parseRootMapping(configBytes []byte) (*yaml.Node, *yaml.Node, error) {
	var doc yaml.Node
	if len(bytes.TrimSpace(configBytes)) == 0 {
		root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{root}}
		return &doc, root, nil
	}

	if err := yaml.Unmarshal(configBytes, &doc); err != nil {
		return nil, nil, fmt.Errorf("invalid yaml: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{root}}
		return &doc, root, nil
	}

	root := doc.Content[0]
	if root.Kind == yaml.ScalarNode && root.Tag == "!!null" {
		root.Kind = yaml.MappingNode
		root.Tag = "!!map"
		root.Value = ""
		root.Content = nil
	}
	if root.Kind != yaml.MappingNode {
		return nil, nil, errors.New("config root must be a YAML mapping")
	}
	return &doc, root, nil
}

func encodeYAMLDoc(doc *yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		_ = enc.Close()
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func findMapKeyIndex(mapping *yaml.Node, key string) int {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Kind == yaml.ScalarNode && mapping.Content[i].Value == key {
			return i
		}
	}
	return -1
}

func buildStringSequenceNode(existing *yaml.Node, items []string) (*yaml.Node, error) {
	commentMap := map[string][]nodeComments{}
	if existing != nil {
		if existing.Kind == yaml.AliasNode {
			return nil, errors.New("target sequence uses a YAML alias and cannot be edited safely in-place")
		}
		if existing.Kind == yaml.SequenceNode {
			for _, item := range existing.Content {
				if item.Kind == yaml.ScalarNode {
					commentMap[item.Value] = append(commentMap[item.Value], nodeComments{
						head: item.HeadComment,
						line: item.LineComment,
						foot: item.FootComment,
					})
				}
			}
		} else if !(existing.Kind == yaml.ScalarNode && existing.Tag == "!!null") {
			return nil, fmt.Errorf("expected YAML sequence, got kind %d", existing.Kind)
		}
	}

	seq := &yaml.Node{
		Kind: yaml.SequenceNode,
		Tag:  "!!seq",
	}
	if existing != nil {
		seq.HeadComment = existing.HeadComment
		seq.LineComment = existing.LineComment
		seq.FootComment = existing.FootComment
	}

	seq.Content = make([]*yaml.Node, 0, len(items))
	for _, item := range items {
		node := &yaml.Node{
			Kind:  yaml.ScalarNode,
			Tag:   "!!str",
			Value: item,
		}
		if queue := commentMap[item]; len(queue) > 0 {
			c := queue[0]
			commentMap[item] = queue[1:]
			node.HeadComment = c.head
			node.LineComment = c.line
			node.FootComment = c.foot
		}
		seq.Content = append(seq.Content, node)
	}
	return seq, nil
}

func buildOrderedStringListMapNode(existing *yaml.Node, keys []string, values [][]string) (*yaml.Node, error) {
	keyComments := map[string]nodeComments{}
	valComments := map[string]nodeComments{}

	if existing != nil {
		if existing.Kind == yaml.AliasNode {
			return nil, errors.New("target mapping uses a YAML alias and cannot be edited safely in-place")
		}
		if existing.Kind == yaml.MappingNode {
			for i := 0; i+1 < len(existing.Content); i += 2 {
				kNode := existing.Content[i]
				vNode := existing.Content[i+1]
				if kNode.Kind == yaml.ScalarNode {
					keyComments[kNode.Value] = nodeComments{
						head: kNode.HeadComment,
						line: kNode.LineComment,
						foot: kNode.FootComment,
					}
					valComments[kNode.Value] = nodeComments{
						head: vNode.HeadComment,
						line: vNode.LineComment,
						foot: vNode.FootComment,
					}
				}
			}
		} else if !(existing.Kind == yaml.ScalarNode && existing.Tag == "!!null") {
			return nil, fmt.Errorf("expected YAML mapping, got kind %d", existing.Kind)
		}
	}

	mapping := &yaml.Node{
		Kind: yaml.MappingNode,
		Tag:  "!!map",
	}
	if existing != nil {
		mapping.HeadComment = existing.HeadComment
		mapping.LineComment = existing.LineComment
		mapping.FootComment = existing.FootComment
	}

	mapping.Content = make([]*yaml.Node, 0, len(keys)*2)
	for i, k := range keys {
		kNode := &yaml.Node{
			Kind:  yaml.ScalarNode,
			Tag:   "!!str",
			Value: k,
		}
		if c, ok := keyComments[k]; ok {
			kNode.HeadComment = c.head
			kNode.LineComment = c.line
			kNode.FootComment = c.foot
		}

		vals := values[i]
		var vNode *yaml.Node
		if len(vals) == 1 {
			vNode = &yaml.Node{
				Kind:  yaml.ScalarNode,
				Tag:   "!!str",
				Value: vals[0],
			}
		} else {
			vNode = &yaml.Node{
				Kind:    yaml.SequenceNode,
				Tag:     "!!seq",
				Content: make([]*yaml.Node, 0, len(vals)),
			}
			for _, v := range vals {
				vNode.Content = append(vNode.Content, &yaml.Node{
					Kind:  yaml.ScalarNode,
					Tag:   "!!str",
					Value: v,
				})
			}
		}
		if c, ok := valComments[k]; ok {
			vNode.HeadComment = c.head
			vNode.LineComment = c.line
			vNode.FootComment = c.foot
		}

		mapping.Content = append(mapping.Content, kNode, vNode)
	}
	return mapping, nil
}

// PatchYAMLRules updates only the top-level `rules` sequence in a YAML config while preserving comments and other keys.
func PatchYAMLRules(configBytes []byte, newRules []string) ([]byte, error) {
	doc, root, err := parseRootMapping(configBytes)
	if err != nil {
		return nil, err
	}

	idx := findMapKeyIndex(root, "rules")
	var existing *yaml.Node
	if idx >= 0 {
		existing = root.Content[idx+1]
	}

	seq, err := buildStringSequenceNode(existing, newRules)
	if err != nil {
		return nil, fmt.Errorf("rules: %w", err)
	}

	if idx >= 0 {
		root.Content[idx+1] = seq
	} else {
		root.Content = append(root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "rules"},
			seq,
		)
	}

	return encodeYAMLDoc(doc)
}

// PatchYAMLRuleProviderPayload updates `payload` (or `rules`) inside a YAML rule-provider file while preserving comments.
func PatchYAMLRuleProviderPayload(fileBytes []byte, items []string) ([]byte, error) {
	doc, root, err := parseRootMapping(fileBytes)
	if err != nil {
		return nil, err
	}

	key := "payload"
	idx := findMapKeyIndex(root, "payload")
	if idx < 0 {
		if rIdx := findMapKeyIndex(root, "rules"); rIdx >= 0 {
			key = "rules"
			idx = rIdx
		}
	}

	var existing *yaml.Node
	if idx >= 0 {
		existing = root.Content[idx+1]
	}

	seq, err := buildStringSequenceNode(existing, items)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}

	if idx >= 0 {
		root.Content[idx+1] = seq
	} else {
		root.Content = append(root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
			seq,
		)
	}

	return encodeYAMLDoc(doc)
}

// PatchYAMLDNSPolicies updates dns.nameserver-policy, dns.fake-ip-filter, and/or top-level hosts while preserving comments.
func PatchYAMLDNSPolicies(configBytes []byte, patch DNSPolicyPatch) ([]byte, error) {
	doc, root, err := parseRootMapping(configBytes)
	if err != nil {
		return nil, err
	}

	if patch.NameServerPolicy != nil || patch.FakeIPFilter != nil {
		dnsIdx := findMapKeyIndex(root, "dns")
		var dnsNode *yaml.Node
		if dnsIdx >= 0 {
			dnsNode = root.Content[dnsIdx+1]
			if dnsNode.Kind == yaml.AliasNode {
				return nil, errors.New("dns section uses a YAML alias and cannot be edited safely in-place")
			}
			if dnsNode.Kind == yaml.ScalarNode && dnsNode.Tag == "!!null" {
				dnsNode.Kind = yaml.MappingNode
				dnsNode.Tag = "!!map"
				dnsNode.Value = ""
				dnsNode.Content = nil
			}
			if dnsNode.Kind != yaml.MappingNode {
				return nil, errors.New("dns section must be a YAML mapping")
			}
		} else {
			dnsNode = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			root.Content = append(root.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "dns"},
				dnsNode,
			)
		}

		if patch.NameServerPolicy != nil {
			entries := *patch.NameServerPolicy
			keys := make([]string, len(entries))
			vals := make([][]string, len(entries))
			for i, entry := range entries {
				keys[i] = entry.Pattern
				vals[i] = entry.Servers
			}

			nspIdx := findMapKeyIndex(dnsNode, "nameserver-policy")
			var existing *yaml.Node
			if nspIdx >= 0 {
				existing = dnsNode.Content[nspIdx+1]
			}
			newNode, err := buildOrderedStringListMapNode(existing, keys, vals)
			if err != nil {
				return nil, fmt.Errorf("dns.nameserver-policy: %w", err)
			}
			if nspIdx >= 0 {
				dnsNode.Content[nspIdx+1] = newNode
			} else {
				dnsNode.Content = append(dnsNode.Content,
					&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "nameserver-policy"},
					newNode,
				)
			}
		}

		if patch.FakeIPFilter != nil {
			fifIdx := findMapKeyIndex(dnsNode, "fake-ip-filter")
			var existing *yaml.Node
			if fifIdx >= 0 {
				existing = dnsNode.Content[fifIdx+1]
			}
			seq, err := buildStringSequenceNode(existing, *patch.FakeIPFilter)
			if err != nil {
				return nil, fmt.Errorf("dns.fake-ip-filter: %w", err)
			}
			if fifIdx >= 0 {
				dnsNode.Content[fifIdx+1] = seq
			} else {
				dnsNode.Content = append(dnsNode.Content,
					&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "fake-ip-filter"},
					seq,
				)
			}
		}
	}

	if patch.Hosts != nil {
		entries := *patch.Hosts
		keys := make([]string, len(entries))
		vals := make([][]string, len(entries))
		for i, entry := range entries {
			keys[i] = entry.Domain
			vals[i] = entry.Values
		}

		hostsIdx := findMapKeyIndex(root, "hosts")
		var existing *yaml.Node
		if hostsIdx >= 0 {
			existing = root.Content[hostsIdx+1]
		}
		newNode, err := buildOrderedStringListMapNode(existing, keys, vals)
		if err != nil {
			return nil, fmt.Errorf("hosts: %w", err)
		}
		if hostsIdx >= 0 {
			root.Content[hostsIdx+1] = newNode
		} else {
			root.Content = append(root.Content,
				&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "hosts"},
				newNode,
			)
		}
	}

	return encodeYAMLDoc(doc)
}

func ExtractOrderedHosts(configBytes []byte, rawHosts map[string]any) []HostEntry {
	entries := make([]HostEntry, 0, len(rawHosts))
	seen := make(map[string]struct{}, len(rawHosts))

	if len(configBytes) > 0 && !IsAgeEncrypted(configBytes) {
		if _, root, err := parseRootMapping(configBytes); err == nil {
			if idx := findMapKeyIndex(root, "hosts"); idx >= 0 {
				hostsNode := root.Content[idx+1]
				if hostsNode.Kind == yaml.MappingNode {
					for i := 0; i+1 < len(hostsNode.Content); i += 2 {
						kNode := hostsNode.Content[i]
						if kNode.Kind != yaml.ScalarNode {
							continue
						}
						domain := kNode.Value
						if rawVal, ok := rawHosts[domain]; ok {
							if vals, err := utils.ToStringSlice(rawVal); err == nil {
								entries = append(entries, HostEntry{Domain: domain, Values: vals})
								seen[domain] = struct{}{}
							}
						}
					}
				}
			}
		}
	}

	remaining := make([]string, 0)
	for domain := range rawHosts {
		if _, ok := seen[domain]; !ok {
			remaining = append(remaining, domain)
		}
	}
	sort.Strings(remaining)
	for _, domain := range remaining {
		if vals, err := utils.ToStringSlice(rawHosts[domain]); err == nil {
			entries = append(entries, HostEntry{Domain: domain, Values: vals})
		}
	}
	return entries
}

func ExtractDNSPolicies(configBytes []byte, rawCfg *RawConfig) DNSPoliciesSnapshot {
	snap := DNSPoliciesSnapshot{
		DNSEnabled:       rawCfg.DNS.Enable,
		EnhancedMode:     rawCfg.DNS.EnhancedMode.String(),
		UseHosts:         rawCfg.DNS.UseHosts,
		FakeIPFilterMode: rawCfg.DNS.FakeIPFilterMode.String(),
		NameServerPolicy: make([]NameServerPolicyEntry, 0),
		FakeIPFilter:     append([]string(nil), rawCfg.DNS.FakeIPFilter...),
		Hosts:            ExtractOrderedHosts(configBytes, rawCfg.Hosts),
		AvailableServers: make([]string, 0),
	}

	if snap.FakeIPFilter == nil {
		snap.FakeIPFilter = []string{}
	}

	if rawCfg.DNS.NameServerPolicy != nil {
		for pair := rawCfg.DNS.NameServerPolicy.Oldest(); pair != nil; pair = pair.Next() {
			if servers, err := utils.ToStringSlice(pair.Value); err == nil {
				snap.NameServerPolicy = append(snap.NameServerPolicy, NameServerPolicyEntry{
					Pattern: pair.Key,
					Servers: servers,
				})
			}
		}
	}

	seenServer := map[string]struct{}{}
	addServers := func(list []string) {
		for _, s := range list {
			s = strings.TrimSpace(s)
			if s == "" {
				continue
			}
			if _, ok := seenServer[s]; !ok {
				seenServer[s] = struct{}{}
				snap.AvailableServers = append(snap.AvailableServers, s)
			}
		}
	}
	addServers(rawCfg.DNS.NameServer)
	addServers(rawCfg.DNS.Fallback)
	addServers(rawCfg.DNS.DefaultNameserver)
	addServers(rawCfg.DNS.ProxyServerNameserver)
	addServers(rawCfg.DNS.DirectNameServer)
	for _, p := range snap.NameServerPolicy {
		addServers(p.Servers)
	}

	return snap
}

func BuildOrderedNameServerPolicy(entries []NameServerPolicyEntry) *orderedmap.OrderedMap[string, any] {
	om := orderedmap.New[string, any](len(entries))
	for _, e := range entries {
		if len(e.Servers) == 1 {
			om.Set(e.Pattern, e.Servers[0])
		} else {
			om.Set(e.Pattern, append([]string(nil), e.Servers...))
		}
	}
	return om
}

func BuildHostsMap(entries []HostEntry) map[string]any {
	m := make(map[string]any, len(entries))
	for _, e := range entries {
		if len(e.Values) == 1 {
			m[e.Domain] = e.Values[0]
		} else {
			m[e.Domain] = append([]string(nil), e.Values...)
		}
	}
	return m
}

// PatchYAMLProxyGroups updates only the top-level `proxy-groups` sequence in a YAML config while preserving comments and other keys.
func PatchYAMLProxyGroups(configBytes []byte, groups []map[string]any) ([]byte, error) {
	doc, root, err := parseRootMapping(configBytes)
	if err != nil {
		return nil, err
	}

	idx := findMapKeyIndex(root, "proxy-groups")
	if idx >= 0 {
		existing := root.Content[idx+1]
		if existing.Kind == yaml.AliasNode {
			return nil, errors.New("proxy-groups uses a YAML alias and cannot be edited safely in-place")
		}
	}

	var seqNode yaml.Node
	if err := seqNode.Encode(groups); err != nil {
		return nil, fmt.Errorf("encode proxy-groups: %w", err)
	}
	if idx >= 0 {
		existing := root.Content[idx+1]
		seqNode.HeadComment = existing.HeadComment
		seqNode.LineComment = existing.LineComment
		seqNode.FootComment = existing.FootComment
		root.Content[idx+1] = &seqNode
	} else {
		root.Content = append(root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "proxy-groups"},
			&seqNode,
		)
	}

	return encodeYAMLDoc(doc)
}

// PatchYAMLRuleProviders updates only the top-level `rule-providers` mapping in a YAML config while preserving comments and other keys.
func PatchYAMLRuleProviders(configBytes []byte, providers map[string]map[string]any) ([]byte, error) {
	doc, root, err := parseRootMapping(configBytes)
	if err != nil {
		return nil, err
	}

	idx := findMapKeyIndex(root, "rule-providers")
	if idx >= 0 {
		existing := root.Content[idx+1]
		if existing.Kind == yaml.AliasNode {
			return nil, errors.New("rule-providers uses a YAML alias and cannot be edited safely in-place")
		}
	}

	var mapNode yaml.Node
	if err := mapNode.Encode(providers); err != nil {
		return nil, fmt.Errorf("encode rule-providers: %w", err)
	}
	if idx >= 0 {
		existing := root.Content[idx+1]
		mapNode.HeadComment = existing.HeadComment
		mapNode.LineComment = existing.LineComment
		mapNode.FootComment = existing.FootComment
		root.Content[idx+1] = &mapNode
	} else {
		root.Content = append(root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "rule-providers"},
			&mapNode,
		)
	}

	return encodeYAMLDoc(doc)
}
