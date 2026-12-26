package singbox

import (
	"encoding/json"
	"errors"
	"github.com/disfelz/unblock/internal/engines"
	"net/netip"
)

var ErrSwitch = errors.New("для этой конфигурации нужна отдельная переустановка. Сначала сохраните домены и прежний профиль")

// SwitchOutbound only accepts the generated mixed verifier and a single, scoped upstream exclusion.
// Unknown route settings are preserved verbatim as JSON values.
func SwitchOutbound(data []byte, req engines.ConfigRequest) ([]byte, netip.Addr, netip.Addr, error) {
	var zero netip.Addr
	next, err := profile(req)
	if err != nil {
		return nil, zero, zero, err
	}
	var doc, route rawObject
	var out, endpoints, rules []rawObject
	var inputs []struct {
		Tag, Listen, Type string
		Auto              bool `json:"auto_route"`
	}
	if json.Unmarshal(data, &doc) != nil || json.Unmarshal(doc["route"], &route) != nil ||
		json.Unmarshal(route["rules"], &rules) != nil || json.Unmarshal(doc["outbounds"], &out) != nil ||
		json.Unmarshal(doc["inbounds"], &inputs) != nil {
		return nil, zero, zero, ErrSwitch
	}
	if _, ok := doc["endpoints"]; ok && json.Unmarshal(doc["endpoints"], &endpoints) != nil {
		return nil, zero, zero, ErrSwitch
	}
	verify := false
	for _, in := range inputs {
		if in.Auto {
			return nil, zero, zero, ErrSwitch
		}
		if in.Type == "mixed" && in.Tag == "verify" && in.Listen == "127.0.0.1" {
			verify = true
		}
	}
	if !verify || len(rules) == 0 || string(rules[0]["inbound"]) != `"verify"` || string(rules[0]["outbound"]) != `"proxy"` {
		return nil, zero, zero, ErrSwitch
	}
	var oldHost string
	count := 0
	var direct []rawObject
	for _, entry := range out {
		switch string(entry["tag"]) {
		case `"proxy"`:
			count++
			if json.Unmarshal(entry["server"], &oldHost) != nil {
				return nil, zero, zero, ErrSwitch
			}
		case `"direct"`:
			direct = append(direct, entry)
		default:
			return nil, zero, zero, ErrSwitch
		}
	}
	for _, ep := range endpoints {
		var peers []struct{ Address string }
		if string(ep["tag"]) != `"proxy"` || string(ep["type"]) != `"wireguard"` || json.Unmarshal(ep["peers"], &peers) != nil || len(peers) != 1 {
			return nil, zero, zero, ErrSwitch
		}
		count++
		oldHost = peers[0].Address
	}
	old, err := netip.ParseAddr(oldHost)
	if err != nil || !old.Is4() || count != 1 || len(direct) != 1 {
		return nil, zero, zero, ErrSwitch
	}
	excluded := 0
	for _, rule := range rules {
		var cidr string
		if len(rule) == 2 && string(rule["outbound"]) == `"direct"` && json.Unmarshal(rule["ip_cidr"], &cidr) == nil && cidr == old.String()+"/32" {
			excluded++
			rule["ip_cidr"], _ = json.Marshal(next.ip.String() + "/32")
		}
	}
	if excluded != 1 {
		return nil, zero, zero, ErrSwitch
	}
	route["rules"], _ = json.Marshal(rules)
	doc["route"], _ = json.Marshal(route)
	delete(doc, "endpoints")
	if next.wg {
		doc["endpoints"], _ = json.Marshal([]object{next.config})
		doc["outbounds"], _ = json.Marshal(direct)
	} else {
		doc["outbounds"], _ = json.Marshal([]any{direct[0], next.config})
	}
	result, err := json.MarshalIndent(doc, "", "  ")
	return result, old, next.ip, err
}
