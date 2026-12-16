package route

import (
	"errors"
	"io"
	"sort"
	"time"

	"github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/hub/executor"
	"github.com/metacubex/mihomo/tunnel"

	"github.com/metacubex/chi"
	"github.com/metacubex/chi/render"
	"github.com/metacubex/http"
)

const maxRuleEditBodyBytes = 10 << 20 // 10 MiB

func ruleRouter() http.Handler {
	r := chi.NewRouter()
	r.Get("/", getRules)
	r.Get("/raw", getRawRules)
	r.Get("/meta", getRulesMeta)
	if !embedMode { // disallow update/patch rules in embed mode
		r.Patch("/disable", disableRules)
		r.Put("/", updateLiveRules)
		r.Post("/insert", insertLiveRule)
	}
	return r
}

type Rule struct {
	Index   int    `json:"index"`
	Type    string `json:"type"`
	Payload string `json:"payload"`
	Proxy   string `json:"proxy"`
	Size    int    `json:"size"`
	Raw     string `json:"raw,omitempty"`

	// Extra contains information from RuleWrapper
	Extra *RuleExtra `json:"extra,omitempty"`
}

type RuleExtra struct {
	Disabled  bool      `json:"disabled"`
	HitCount  uint64    `json:"hitCount"`
	HitAt     time.Time `json:"hitAt"`
	MissCount uint64    `json:"missCount"`
	MissAt    time.Time `json:"missAt"`
}

func getRules(w http.ResponseWriter, r *http.Request) {
	rawRules := tunnel.Rules()
	rules := make([]Rule, 0, len(rawRules))
	for index, rule := range rawRules {
		r := Rule{
			Index:   index,
			Type:    rule.RuleType().String(),
			Payload: rule.Payload(),
			Proxy:   rule.Adapter(),
			Size:    -1,
		}
		if ruleWrapper, ok := rule.(constant.RuleWrapper); ok {
			r.Raw = ruleWrapper.Raw()
			r.Extra = &RuleExtra{
				Disabled:  ruleWrapper.IsDisabled(),
				HitCount:  ruleWrapper.HitCount(),
				HitAt:     ruleWrapper.HitAt(),
				MissCount: ruleWrapper.MissCount(),
				MissAt:    ruleWrapper.MissAt(),
			}
			rule = ruleWrapper.Unwrap() // unwrap RuleWrapper
		}
		if rule.RuleType() == constant.GEOIP || rule.RuleType() == constant.GEOSITE {
			r.Size = rule.(constant.RuleGroup).GetRecodeSize()
		}
		rules = append(rules, r)

	}

	render.JSON(w, r, render.M{
		"rules": rules,
	})
}

func writeExecutorEditError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, executor.ErrConflict):
		render.Status(r, http.StatusConflict)
	case errors.Is(err, executor.ErrValidation), errors.Is(err, executor.ErrNotPersistable):
		render.Status(r, http.StatusBadRequest)
	default:
		render.Status(r, http.StatusInternalServerError)
	}
	render.JSON(w, r, newError(err.Error()))
}

func getRawRules(w http.ResponseWriter, r *http.Request) {
	state := executor.GetRawRules()
	if embedMode {
		state.Editable = false
		state.Persistable = false
		state.Reason = "editing rules is disabled in embed mode"
	}
	render.JSON(w, r, state)
}

func updateLiveRules(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Rules   []string `json:"rules"`
		Persist *bool    `json:"persist"`
		Hash    string   `json:"hash"`
	}
	if err := render.DecodeJSON(io.LimitReader(r.Body, maxRuleEditBodyBytes), &req); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}

	persist := true
	if req.Persist != nil {
		persist = *req.Persist
	}

	state, err := executor.UpdateLiveRules(req.Rules, persist, req.Hash)
	if err != nil {
		writeExecutorEditError(w, r, err)
		return
	}

	render.JSON(w, r, state)
}

func insertLiveRule(w http.ResponseWriter, r *http.Request) {
	var req executor.InsertRuleRequest
	if err := render.DecodeJSON(io.LimitReader(r.Body, maxRuleEditBodyBytes), &req); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}

	result, err := executor.InsertLiveRule(req)
	if err != nil {
		writeExecutorEditError(w, r, err)
		return
	}

	render.JSON(w, r, result)
}

func getRulesMeta(w http.ResponseWriter, r *http.Request) {
	subRulesMap := tunnel.SubRules()
	subRuleNames := make([]string, 0, len(subRulesMap))
	for name := range subRulesMap {
		subRuleNames = append(subRuleNames, name)
	}
	sort.Strings(subRuleNames)

	render.JSON(w, r, render.M{
		"subRules": subRuleNames,
		"ruleTypes": []string{
			"DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX", "DOMAIN-WILDCARD",
			"GEOSITE", "GEOIP", "SRC-GEOIP", "IP-ASN", "SRC-IP-ASN",
			"IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR", "IP-SUFFIX", "SRC-IP-SUFFIX",
			"DST-PORT", "SRC-PORT", "IN-PORT", "DSCP",
			"PROCESS-NAME", "PROCESS-PATH", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX",
			"PROCESS-NAME-WILDCARD", "PROCESS-PATH-WILDCARD",
			"NETWORK", "UID", "IN-TYPE", "IN-USER", "IN-NAME", "REMATCH-NAME",
			"RULE-SET", "SUB-RULE", "AND", "OR", "NOT", "MATCH",
		},
	})
}

// disableRules disable or enable rules by their indexes.
func disableRules(w http.ResponseWriter, r *http.Request) {
	// key: rule index, value: disabled
	var payload map[int]bool
	if err := render.DecodeJSON(r.Body, &payload); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}

	if len(payload) != 0 {
		rules := tunnel.Rules()
		for index, disabled := range payload {
			if index < 0 || index >= len(rules) {
				continue
			}
			rule := rules[index]
			if ruleWrapper, ok := rule.(constant.RuleWrapper); ok {
				ruleWrapper.SetDisabled(disabled)
			}
		}
	}

	render.NoContent(w, r)
}
