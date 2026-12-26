package singbox

import (
	"encoding/base64"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

func parseWireGuard(raw, pinned string) (parsedProfile, error) { return wireGuard(raw, pinned, false) }
func wireGuard(raw, pinned string, inspectOnly bool) (parsedProfile, error) {
	invalid := errors.New("нужен WireGuard-конфиг с одним Interface и одним Peer, с маршрутом 0.0.0.0/0")
	if len(raw) > 32768 {
		return parsedProfile{}, invalid
	}
	sections := map[string]map[string]string{}
	var active map[string]string
	for _, line := range strings.Split(raw, "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if line == "[Interface]" || line == "[Peer]" {
			if sections[line] != nil {
				return parsedProfile{}, invalid
			}
			active = map[string]string{}
			sections[line] = active
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		v = strings.TrimSpace(v)
		if !ok || active == nil || active[k] != "" || v == "" {
			return parsedProfile{}, invalid
		}
		active[k] = v
	}
	iface, peer := sections["[Interface]"], sections["[Peer]"]
	for k := range iface {
		switch k {
		case "PrivateKey", "Address", "MTU":
		case "DNS":
			return parsedProfile{}, errors.New("поле DNS из WireGuard не применяется. Уберите его, если согласны использовать DNS UNBLOCK")
		case "PostUp", "PostDown", "PreUp", "PreDown":
			return parsedProfile{}, errors.New("команды WireGuard не поддерживаются")
		default:
			return parsedProfile{}, invalid
		}
	}
	for k := range peer {
		switch k {
		case "PublicKey", "PresharedKey", "Endpoint", "AllowedIPs", "PersistentKeepalive":
		default:
			return parsedProfile{}, invalid
		}
	}
	for _, k := range []string{iface["PrivateKey"], peer["PublicKey"]} {
		if !validWGKey(k) {
			return parsedProfile{}, invalid
		}
	}
	address := strings.Split(iface["Address"], ",")
	v4 := false
	for i, a := range address {
		address[i] = strings.TrimSpace(a)
		p, err := netip.ParsePrefix(address[i])
		if err != nil {
			return parsedProfile{}, invalid
		}
		if !p.Addr().Is4() || !p.Addr().IsGlobalUnicast() {
			return parsedProfile{}, errors.New("для WireGuard нужен unicast IPv4 в Address")
		}
		v4 = true
	}
	if !v4 {
		return parsedProfile{}, invalid
	}
	allowed := strings.Split(peer["AllowedIPs"], ",")
	full := false
	for i, a := range allowed {
		allowed[i] = strings.TrimSpace(a)
		p, err := netip.ParsePrefix(allowed[i])
		if err != nil {
			return parsedProfile{}, invalid
		}
		if !p.Addr().Is4() || p != p.Masked() {
			return parsedProfile{}, errors.New("поддерживаются только сети IPv4 в AllowedIPs")
		}
		full = full || p.String() == "0.0.0.0/0"
	}
	if !full {
		return parsedProfile{}, invalid
	}
	host, p, err := net.SplitHostPort(peer["Endpoint"])
	if err != nil || !validHost(host) {
		return parsedProfile{}, invalid
	}
	port, err := parsePort(p, 0)
	if err != nil {
		return parsedProfile{}, err
	}
	var ip netip.Addr
	if _, parseErr := netip.ParseAddr(host); !inspectOnly || parseErr == nil {
		ip, err = endpointIP(host, pinned)
		if err != nil {
			return parsedProfile{}, err
		}
	}
	remote := object{"address": ip.String(), "port": port, "public_key": peer["PublicKey"], "allowed_ips": allowed}
	if k := peer["PresharedKey"]; k != "" {
		if !validWGKey(k) {
			return parsedProfile{}, invalid
		}
		remote["pre_shared_key"] = k
	}
	config := object{"type": "wireguard", "tag": "proxy", "system": false, "address": address, "private_key": iface["PrivateKey"], "peers": []object{remote}}
	if mtu := iface["MTU"]; mtu != "" {
		n, err := strconv.Atoi(mtu)
		if err != nil || n < 576 || n > 9000 {
			return parsedProfile{}, invalid
		}
		config["mtu"] = n
	}
	if keepalive := peer["PersistentKeepalive"]; keepalive != "" {
		n, err := strconv.Atoi(keepalive)
		if err != nil || n < 0 || n > 65535 {
			return parsedProfile{}, invalid
		}
		remote["persistent_keepalive_interval"] = n
	}
	if inspectOnly {
		remote["address"] = strings.ToLower(host)
		config["server"], config["server_port"] = remote["address"], port
	}
	return parsedProfile{ip: ip, wg: true, config: config}, nil
}

func validWGKey(s string) bool {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == 32
}

// NormalizeProfile returns sensitive data for local comparison only. Never expose this map to the UI.
func NormalizeProfile(raw string) (map[string]any, error) {
	raw = strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	if strings.HasPrefix(raw, "[") || strings.HasPrefix(raw, "#") {
		profile, err := wireGuard(raw, "", true)
		if err != nil {
			return nil, err
		}
		return profile.config, nil
	}
	out, err := ParseProxyURI(raw)
	if err != nil {
		return nil, err
	}
	host := out["server"].(string)
	if _, err := netip.ParseAddr(host); err == nil {
		if _, err = endpointIP(host, ""); err != nil {
			return nil, err
		}
	}
	if tls, ok := out["tls"].(object); ok && tls["server_name"] == "" {
		tls["server_name"] = host
	}
	return out, nil
}
