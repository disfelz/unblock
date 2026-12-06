package singbox

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestPatchBlockedDomains(t *testing.T) {
	oldCIDRs, _ := json.Marshal(ExtraAppCIDRs([]string{"telegram.org"}))
	old := []byte(`{"inbounds":[{"tag":"tun-in"}],"dns":{"strategy":"ipv4_only"},"outbounds":[{"tag":"proxy","password":"fixture"}],"endpoints":[{"tag":"wg"}],"route":{"final":"direct","rules":[{"rule_set":"selected","outbound":"proxy"},{"ip_cidr":` + string(oldCIDRs) + `,"outbound":"proxy"},{"ip_cidr":["192.0.2.0/24"],"outbound":"proxy"}],"rule_set":[{"type":"inline","tag":"selected","rules":[{"domain_suffix":["telegram.org"]}]}]}}`)
	patched, err := PatchBlockedDomains(old, []string{"ROBLOX.COM.", "roblox.com"})
	if err != nil {
		t.Fatal(err)
	}
	var before, after rawObject
	if err := json.Unmarshal(old, &before); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(patched, &after); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"inbounds", "dns", "outbounds", "endpoints"} {
		var compactBefore, compactAfter json.RawMessage
		compactBefore, _ = json.Marshal(before[key])
		compactAfter, _ = json.Marshal(after[key])
		if string(compactBefore) != string(compactAfter) {
			t.Fatalf("%s changed", key)
		}
	}
	parsed, err := parseBlockedConfig(patched)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(parsed.domains, []string{"roblox.com"}) || len(parsed.rules) != 3 {
		t.Fatalf("unexpected selected config: %s", patched)
	}
	for i, want := range [][]string{ExtraAppCIDRs([]string{"roblox.com"}), {"192.0.2.0/24"}} {
		var rule struct {
			CIDRs []string `json:"ip_cidr"`
		}
		if err := json.Unmarshal(parsed.rules[i+1], &rule); err != nil || !slices.Equal(rule.CIDRs, want) {
			t.Fatalf("rule %d: %+v, %v", i+1, rule, err)
		}
	}
	patched, err = PatchBlockedDomains(patched, []string{"example.org"})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err = parseBlockedConfig(patched)
	if err != nil || len(parsed.rules) != 2 {
		t.Fatalf("old generated CIDRs survived: %s (%v)", patched, err)
	}
	if _, err := PatchBlockedDomains([]byte(`{"route":{"final":"proxy"}}`), []string{"example.org"}); err != ErrNotBlockedOnly {
		t.Fatalf("global mode accepted: %v", err)
	}
}
