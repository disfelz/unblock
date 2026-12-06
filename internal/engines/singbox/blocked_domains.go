package singbox

import (
	"encoding/json"
	"errors"
	"slices"
)

var ErrNotBlockedOnly = errors.New("обновление доменов доступно только для установки selective с пресетом blocked-only")

type rawObject = map[string]json.RawMessage

type blockedConfig struct {
	doc, route, selectedSet, domainRule rawObject
	sets, rules, domainRules            []json.RawMessage
	setIndex, proxyIndex                int
	domains                             []string
}

func parseBlockedConfig(data []byte) (*blockedConfig, error) {
	b := &blockedConfig{setIndex: -1, proxyIndex: -1}
	if json.Unmarshal(data, &b.doc) != nil || json.Unmarshal(b.doc["route"], &b.route) != nil {
		return nil, errors.New("не удалось прочитать конфигурацию маршрутизации")
	}
	if string(b.route["final"]) != `"direct"` ||
		json.Unmarshal(b.route["rule_set"], &b.sets) != nil ||
		json.Unmarshal(b.route["rules"], &b.rules) != nil {
		return nil, ErrNotBlockedOnly
	}
	for i, entry := range b.sets {
		var set rawObject
		if json.Unmarshal(entry, &set) != nil || string(set["tag"]) != `"selected"` {
			continue
		}
		if b.setIndex >= 0 || string(set["type"]) != `"inline"` ||
			json.Unmarshal(set["rules"], &b.domainRules) != nil || len(b.domainRules) == 0 ||
			json.Unmarshal(b.domainRules[0], &b.domainRule) != nil ||
			json.Unmarshal(b.domainRule["domain_suffix"], &b.domains) != nil {
			return nil, ErrNotBlockedOnly
		}
		b.setIndex, b.selectedSet = i, set
	}
	for i, entry := range b.rules {
		var rule rawObject
		if json.Unmarshal(entry, &rule) == nil && string(rule["rule_set"]) == `"selected"` && string(rule["outbound"]) == `"proxy"` {
			if b.proxyIndex >= 0 {
				return nil, ErrNotBlockedOnly
			}
			b.proxyIndex = i
		}
	}
	if b.setIndex < 0 || b.proxyIndex < 0 {
		return nil, ErrNotBlockedOnly
	}
	suffixes, err := NormalizeDomainSuffixes(b.domains)
	if err != nil {
		return nil, err
	}
	b.domains = suffixes
	return b, nil
}

// ReadBlockedDomains extracts only the domains from an installed blocked-only config.
func ReadBlockedDomains(data []byte) ([]string, error) {
	b, err := parseBlockedConfig(data)
	if err != nil {
		return nil, err
	}
	return b.domains, nil
}

// PatchBlockedDomains replaces the generated domain and app CIDR rules.
// Unrelated config sections stay opaque to avoid changing engine settings or credentials.
func PatchBlockedDomains(data []byte, domains []string) ([]byte, error) {
	suffixes, err := NormalizeDomainSuffixes(domains)
	if err != nil {
		return nil, err
	}
	b, err := parseBlockedConfig(data)
	if err != nil {
		return nil, err
	}
	b.domainRule["domain_suffix"], _ = json.Marshal(suffixes)
	b.domainRules[0], _ = json.Marshal(b.domainRule)
	b.selectedSet["rules"], _ = json.Marshal(b.domainRules)
	b.sets[b.setIndex], _ = json.Marshal(b.selectedSet)
	after := b.proxyIndex + 1
	if old := ExtraAppCIDRs(b.domains); len(old) != 0 && after < len(b.rules) {
		var candidate rawObject
		var cidrs []string
		if json.Unmarshal(b.rules[after], &candidate) == nil && len(candidate) == 2 &&
			string(candidate["outbound"]) == `"proxy"` && json.Unmarshal(candidate["ip_cidr"], &cidrs) == nil &&
			slices.Equal(cidrs, old) {
			b.rules = slices.Delete(b.rules, after, after+1)
		}
	}
	if cidrs := ExtraAppCIDRs(suffixes); len(cidrs) > 0 {
		rule, _ := json.Marshal(object{"ip_cidr": cidrs, "outbound": "proxy"})
		b.rules = slices.Insert(b.rules, after, json.RawMessage(rule))
	}
	b.route["rules"], _ = json.Marshal(b.rules)
	b.route["rule_set"], _ = json.Marshal(b.sets)
	b.doc["route"], _ = json.Marshal(b.route)
	return json.MarshalIndent(b.doc, "", "  ")
}
