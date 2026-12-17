package provider

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/metacubex/mihomo/component/cidr"
	"github.com/metacubex/mihomo/component/trie"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/metacubex/mihomo/rules/common"

	"go.yaml.in/yaml/v3"
)

var (
	ErrProviderNotEditable = errors.New("rule provider is not a text-editable local file")
	ErrProviderConflict    = errors.New("rule provider file has been modified concurrently; please reload and retry")
)

type RuleProviderContent struct {
	Name        string    `json:"name"`
	Behavior    string    `json:"behavior"`
	Format      string    `json:"format"`
	VehicleType string    `json:"vehicleType"`
	Editable    bool      `json:"editable"`
	Path        string    `json:"path,omitempty"`
	Content     string    `json:"content"`
	Items       []string  `json:"items"`
	Hash        string    `json:"hash"`
	RuleCount   int       `json:"ruleCount"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

type EditableRuleProvider interface {
	Editable() bool
	GetContent() (*RuleProviderContent, error)
	UpdateRawContent(content string, expectedHash string) (*RuleProviderContent, error)
	UpdateItems(items []string, expectedHash string) (*RuleProviderContent, error)
	AppendItems(newItems []string, deduplicate bool) (int, *RuleProviderContent, error)
}

func (rp *ruleSetProvider) Editable() bool {
	if rp == nil || rp.Fetcher == nil || rp.Fetcher.Vehicle() == nil {
		return false
	}
	if rp.VehicleType() != P.File {
		return false
	}
	if rp.format != P.YamlRule && rp.format != P.TextRule {
		if !(rp.format == P.MrsRule && (rp.behavior == P.Domain || rp.behavior == P.IPCIDR)) {
			return false
		}
	}
	path := rp.Fetcher.Vehicle().Path()
	return path != "" && C.Path.IsSafePath(path)
}

func hashBytes(buf []byte) string {
	sum := sha256.Sum256(buf)
	return hex.EncodeToString(sum[:])
}

type numberedItem struct {
	line int
	text string
}

func extractProviderItemsStrict(buf []byte, format P.RuleFormat) ([]numberedItem, error) {
	switch format {
	case P.TextRule:
		var items []numberedItem
		scanner := bufio.NewScanner(bytes.NewReader(buf))
		// Increase max line buffer to handle long regex/rules safely
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		lineNo := 0
		for scanner.Scan() {
			lineNo++
			line := strings.TrimSpace(scanner.Text())
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
				continue
			}
			items = append(items, numberedItem{line: lineNo, text: line})
		}
		if err := scanner.Err(); err != nil {
			return nil, fmt.Errorf("read text rule provider failed: %w", err)
		}
		return items, nil

	case P.YamlRule:
		var doc yaml.Node
		if err := yaml.Unmarshal(buf, &doc); err != nil {
			return nil, fmt.Errorf("invalid yaml: %w", err)
		}
		if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
			return nil, ErrNoPayload
		}
		root := doc.Content[0]
		if root.Kind != yaml.MappingNode {
			return nil, ErrNoPayload
		}
		var listNode *yaml.Node
		for i := 0; i+1 < len(root.Content); i += 2 {
			k := root.Content[i]
			if k.Kind == yaml.ScalarNode && (k.Value == "payload" || k.Value == "rules") {
				listNode = root.Content[i+1]
				break
			}
		}
		if listNode == nil {
			return nil, ErrNoPayload
		}
		if listNode.Kind == yaml.ScalarNode && listNode.Tag == "!!null" {
			return []numberedItem{}, nil
		}
		if listNode.Kind != yaml.SequenceNode {
			return nil, fmt.Errorf("line %d: payload must be a YAML sequence", listNode.Line)
		}

		items := make([]numberedItem, 0, len(listNode.Content))
		for _, itemNode := range listNode.Content {
			if itemNode.Kind != yaml.ScalarNode {
				return nil, fmt.Errorf("line %d: rule entry must be a string", itemNode.Line)
			}
			val := strings.TrimSpace(itemNode.Value)
			if val == "" {
				continue
			}
			items = append(items, numberedItem{line: itemNode.Line, text: val})
		}
		return items, nil

	default:
		return nil, ErrInvalidFormat
	}
}

// ValidateRuleProviderContent strictly validates every rule entry according to format and behavior.
func ValidateRuleProviderContent(buf []byte, behavior P.RuleBehavior, format P.RuleFormat, parse common.ParseRuleFunc) ([]string, error) {
	numbered, err := extractProviderItemsStrict(buf, format)
	if err != nil {
		return nil, err
	}

	items := make([]string, 0, len(numbered))
	switch behavior {
	case P.Domain:
		var builder trie.DomainSetBuilder
		for _, item := range numbered {
			if strings.ContainsRune(item.text, '/') {
				return nil, fmt.Errorf("line %d [%s]: invalid domain: slash is not allowed", item.line, item.text)
			}
			if err := builder.Insert(item.text); err != nil {
				return nil, fmt.Errorf("line %d [%s]: %w", item.line, item.text, err)
			}
			items = append(items, item.text)
		}
	case P.IPCIDR:
		cidrSet := cidr.NewIpCidrSet()
		for _, item := range numbered {
			if err := cidrSet.AddIpCidrForString(item.text); err != nil {
				return nil, fmt.Errorf("line %d [%s]: invalid ip-cidr: %w", item.line, item.text, err)
			}
			items = append(items, item.text)
		}
	case P.Classical:
		c := NewClassicalStrategy(parse)
		for _, item := range numbered {
			if _, err := c.payloadToRule(item.text); err != nil {
				return nil, fmt.Errorf("line %d [%s]: %w", item.line, item.text, err)
			}
			items = append(items, item.text)
		}
	default:
		return nil, fmt.Errorf("unsupported behavior: %s", behavior.String())
	}

	return items, nil
}

func patchYAMLProviderItems(existing []byte, items []string) ([]byte, error) {
	var doc yaml.Node
	if len(bytes.TrimSpace(existing)) == 0 {
		root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{root}}
	} else if err := yaml.Unmarshal(existing, &doc); err != nil {
		return nil, fmt.Errorf("invalid yaml in existing rule provider file: %w", err)
	}

	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		root := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{root}}
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, errors.New("rule provider root must be a YAML mapping")
	}

	key := "payload"
	keyIdx := -1
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Kind == yaml.ScalarNode && (root.Content[i].Value == "payload" || root.Content[i].Value == "rules") {
			key = root.Content[i].Value
			keyIdx = i
			break
		}
	}

	type commentInfo struct {
		head, line, foot string
	}
	comments := map[string][]commentInfo{}
	var existingSeq *yaml.Node
	if keyIdx >= 0 {
		existingSeq = root.Content[keyIdx+1]
		if existingSeq.Kind == yaml.AliasNode {
			return nil, errors.New("rule provider payload uses a YAML alias and cannot be edited safely")
		}
		if existingSeq.Kind == yaml.SequenceNode {
			for _, item := range existingSeq.Content {
				if item.Kind == yaml.ScalarNode {
					comments[item.Value] = append(comments[item.Value], commentInfo{
						head: item.HeadComment,
						line: item.LineComment,
						foot: item.FootComment,
					})
				}
			}
		}
	}

	seq := &yaml.Node{
		Kind:    yaml.SequenceNode,
		Tag:     "!!seq",
		Content: make([]*yaml.Node, 0, len(items)),
	}
	if existingSeq != nil {
		seq.HeadComment = existingSeq.HeadComment
		seq.LineComment = existingSeq.LineComment
		seq.FootComment = existingSeq.FootComment
	}

	for _, item := range items {
		node := &yaml.Node{
			Kind:  yaml.ScalarNode,
			Tag:   "!!str",
			Value: item,
		}
		if q := comments[item]; len(q) > 0 {
			c := q[0]
			comments[item] = q[1:]
			node.HeadComment = c.head
			node.LineComment = c.line
			node.FootComment = c.foot
		}
		seq.Content = append(seq.Content, node)
	}

	if keyIdx >= 0 {
		root.Content[keyIdx+1] = seq
	} else {
		root.Content = append(root.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
			seq,
		)
	}

	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		_ = enc.Close()
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func formatTextProviderItems(existing []byte, items []string) []byte {
	var headerComments []string
	if len(existing) > 0 {
		scanner := bufio.NewScanner(bytes.NewReader(existing))
		for scanner.Scan() {
			raw := scanner.Text()
			trim := strings.TrimSpace(raw)
			if trim == "" || strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, "//") {
				headerComments = append(headerComments, raw)
				continue
			}
			break
		}
	}

	var sb strings.Builder
	for _, line := range headerComments {
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	for _, item := range items {
		sb.WriteString(item)
		sb.WriteByte('\n')
	}
	return []byte(sb.String())
}

func (rp *ruleSetProvider) readCurrentFile() ([]byte, error) {
	path := rp.Fetcher.Vehicle().Path()
	buf, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			if rp.format == P.YamlRule {
				return []byte("payload: []\n"), nil
			}
			return []byte(""), nil
		}
		return nil, err
	}
	return buf, nil
}

func (rp *ruleSetProvider) buildState(buf []byte, items []string) *RuleProviderContent {
	if items == nil {
		items = []string{}
	}
	return &RuleProviderContent{
		Name:        rp.Fetcher.Name(),
		Behavior:    rp.behavior.String(),
		Format:      rp.format.String(),
		VehicleType: rp.VehicleType().String(),
		Editable:    rp.Editable(),
		Path:        rp.Fetcher.Vehicle().Path(),
		Content:     string(buf),
		Items:       items,
		Hash:        hashBytes(buf),
		RuleCount:   rp.strategy.Count(),
		UpdatedAt:   rp.UpdatedAt(),
	}
}

func (rp *ruleSetProvider) GetContent() (*RuleProviderContent, error) {
	if !rp.Editable() {
		return nil, ErrProviderNotEditable
	}
	rp.editMux.Lock()
	defer rp.editMux.Unlock()

	buf, err := rp.readCurrentFile()
	if err != nil {
		return nil, err
	}

	if rp.format == P.MrsRule {
		items := rp.dumpMrsItemsLocked()
		content := ""
		if len(items) > 0 {
			content = strings.Join(items, "\n") + "\n"
		}
		state := rp.buildState(buf, items)
		state.Content = content
		return state, nil
	}

	numbered, err := extractProviderItemsStrict(buf, rp.format)
	items := make([]string, 0, len(numbered))
	if err == nil {
		for _, item := range numbered {
			items = append(items, item.text)
		}
	}

	return rp.buildState(buf, items), nil
}

func (rp *ruleSetProvider) applyBytesLocked(newBuf []byte, expectedHash string) (*RuleProviderContent, error) {
	if expectedHash != "" {
		curBuf, err := rp.readCurrentFile()
		if err != nil {
			return nil, err
		}
		if hashBytes(curBuf) != expectedHash {
			return nil, ErrProviderConflict
		}
	}

	items, err := ValidateRuleProviderContent(newBuf, rp.behavior, rp.format, rp.parse)
	if err != nil {
		return nil, err
	}

	if _, _, err := rp.Fetcher.SideUpdate(newBuf); err != nil {
		return nil, err
	}

	return rp.buildState(newBuf, items), nil
}

func (rp *ruleSetProvider) dumpMrsItemsLocked() []string {
	items := make([]string, 0)
	if ms, ok := rp.strategy.(mrsRuleStrategy); ok {
		ms.DumpMrs(func(key string) bool {
			items = append(items, key)
			return true
		})
	}
	return items
}

func (rp *ruleSetProvider) applyMrsItemsLocked(items []string, expectedHash string) (*RuleProviderContent, error) {
	if expectedHash != "" {
		curBuf, err := rp.readCurrentFile()
		if err != nil {
			return nil, err
		}
		if hashBytes(curBuf) != expectedHash {
			return nil, ErrProviderConflict
		}
	}

	textBuf := []byte(strings.Join(items, "\n"))
	validated, err := ValidateRuleProviderContent(textBuf, rp.behavior, P.TextRule, rp.parse)
	if err != nil {
		return nil, err
	}

	mrsBuf, err := EncodeItemsToMrs(validated, rp.behavior)
	if err != nil {
		return nil, err
	}

	if _, _, err := rp.Fetcher.SideUpdate(mrsBuf); err != nil {
		return nil, err
	}

	dumped := rp.dumpMrsItemsLocked()
	state := rp.buildState(mrsBuf, dumped)
	if len(dumped) > 0 {
		state.Content = strings.Join(dumped, "\n") + "\n"
	} else {
		state.Content = ""
	}
	return state, nil
}

func (rp *ruleSetProvider) UpdateRawContent(content string, expectedHash string) (*RuleProviderContent, error) {
	if !rp.Editable() {
		return nil, ErrProviderNotEditable
	}
	rp.editMux.Lock()
	defer rp.editMux.Unlock()

	if rp.format == P.MrsRule {
		numbered, err := extractProviderItemsStrict([]byte(content), P.TextRule)
		if err != nil {
			return nil, err
		}
		items := make([]string, 0, len(numbered))
		for _, item := range numbered {
			items = append(items, item.text)
		}
		return rp.applyMrsItemsLocked(items, expectedHash)
	}

	return rp.applyBytesLocked([]byte(content), expectedHash)
}

func (rp *ruleSetProvider) UpdateItems(items []string, expectedHash string) (*RuleProviderContent, error) {
	if !rp.Editable() {
		return nil, ErrProviderNotEditable
	}
	rp.editMux.Lock()
	defer rp.editMux.Unlock()

	curBuf, err := rp.readCurrentFile()
	if err != nil {
		return nil, err
	}
	if expectedHash != "" && hashBytes(curBuf) != expectedHash {
		return nil, ErrProviderConflict
	}

	cleaned := make([]string, 0, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item != "" {
			cleaned = append(cleaned, item)
		}
	}

	var newBuf []byte
	switch rp.format {
	case P.YamlRule:
		newBuf, err = patchYAMLProviderItems(curBuf, cleaned)
		if err != nil {
			return nil, err
		}
	case P.TextRule:
		newBuf = formatTextProviderItems(curBuf, cleaned)
	case P.MrsRule:
		return rp.applyMrsItemsLocked(cleaned, "")
	default:
		return nil, ErrInvalidFormat
	}

	return rp.applyBytesLocked(newBuf, "")
}

func (rp *ruleSetProvider) AppendItems(newItems []string, deduplicate bool) (int, *RuleProviderContent, error) {
	if !rp.Editable() {
		return 0, nil, ErrProviderNotEditable
	}
	rp.editMux.Lock()
	defer rp.editMux.Unlock()

	curBuf, err := rp.readCurrentFile()
	if err != nil {
		return 0, nil, err
	}

	var items []string
	var seen map[string]struct{}
	if rp.format == P.MrsRule {
		existing := rp.dumpMrsItemsLocked()
		items = make([]string, 0, len(existing)+len(newItems))
		seen = make(map[string]struct{}, len(existing))
		for _, item := range existing {
			items = append(items, item)
			seen[item] = struct{}{}
		}
	} else {
		existingNumbered, err := extractProviderItemsStrict(curBuf, rp.format)
		if err != nil {
			return 0, nil, err
		}
		items = make([]string, 0, len(existingNumbered)+len(newItems))
		seen = make(map[string]struct{}, len(existingNumbered))
		for _, item := range existingNumbered {
			items = append(items, item.text)
			seen[item.text] = struct{}{}
		}
	}

	addedItems := make([]string, 0, len(newItems))
	for _, raw := range newItems {
		item := strings.TrimSpace(raw)
		if item == "" {
			continue
		}
		if deduplicate {
			if _, ok := seen[item]; ok {
				continue
			}
		}
		items = append(items, item)
		addedItems = append(addedItems, item)
		seen[item] = struct{}{}
	}

	if len(addedItems) == 0 {
		return 0, rp.buildState(curBuf, items), nil
	}

	var newBuf []byte
	switch rp.format {
	case P.YamlRule:
		newBuf, err = patchYAMLProviderItems(curBuf, items)
		if err != nil {
			return 0, nil, err
		}
	case P.TextRule:
		var sb strings.Builder
		sb.Write(curBuf)
		if len(curBuf) > 0 && curBuf[len(curBuf)-1] != '\n' {
			sb.WriteByte('\n')
		}
		for _, item := range addedItems {
			sb.WriteString(item)
			sb.WriteByte('\n')
		}
		newBuf = []byte(sb.String())
	case P.MrsRule:
		state, err := rp.applyMrsItemsLocked(items, "")
		if err != nil {
			return 0, nil, err
		}
		return len(addedItems), state, nil
	default:
		return 0, nil, ErrInvalidFormat
	}

	state, err := rp.applyBytesLocked(newBuf, "")
	if err != nil {
		return 0, nil, err
	}
	return len(addedItems), state, nil
}
