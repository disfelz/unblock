package singbox

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"strings"

	"github.com/disfelz/unblock/internal/engines"
	"github.com/disfelz/unblock/internal/probe"
)

type object = map[string]any

type Engine struct{}

func New() *Engine           { return &Engine{} }
func (*Engine) Name() string { return "sing-box" }

const TProxyPort = 7893
const DNSPort = 7894
const CheckPort = 17893
const TunAddress = "198.18.42.1/30"

func (e *Engine) GenerateConfig(p *probe.DevicePassport, req engines.ConfigRequest) ([]byte, error) {
	proxy, err := profile(req)
	if err != nil {
		return nil, err
	}
	if p == nil || (!p.HasTProxy && !p.HasTun) {
		return nil, errors.New("требуется TPROXY или TUN")
	}
	port := req.TProxyPort
	if port == 0 {
		port = TProxyPort
	}
	if port < 1024 || port > 65535 || port == CheckPort || port == DNSPort {
		return nil, errors.New("недопустимый порт прокси")
	}

	rules := []object{
		{"inbound": "verify", "outbound": "proxy"},
		{"inbound": "dns-in", "action": "hijack-dns"},
		{"action": "sniff"},
		{"port": 53, "action": "hijack-dns"},
		{"protocol": "dns", "action": "hijack-dns"},
		{"port": 853, "action": "reject"},
		{"ip_cidr": proxy.ip.String() + "/32", "outbound": "direct"},
		{"ip_is_private": true, "outbound": "direct"},
	}
	final := "proxy"
	switch req.Mode {
	case engines.ModeGlobal:
	case engines.ModeSelective:
		switch req.Preset {
		case "", "ru-direct":
			rules = append(rules, object{"domain_suffix": []string{".ru", ".su", ".xn--p1ai"}, "outbound": "direct"})
		case "blocked-only":
			if len(req.DomainSuffixes) == 0 || len(req.DomainSuffixes) > 8192 {
				return nil, errors.New("задайте от 1 до 8192 доменных суффиксов")
			}
			seen := make(map[string]struct{}, len(req.DomainSuffixes))
			suffixes := make([]string, 0, len(req.DomainSuffixes))
			for _, d := range req.DomainSuffixes {
				d = strings.ToLower(strings.Trim(strings.TrimPrefix(strings.TrimSpace(d), "*."), "."))
				if !validHost(d) || !strings.Contains(d, ".") {
					return nil, errors.New("список содержит недопустимый домен")
				}
				if _, dup := seen[d]; dup {
					continue
				}
				seen[d] = struct{}{}
				suffixes = append(suffixes, d)
			}
			rules = append(rules, object{"rule_set": "selected", "outbound": "proxy"})
			if appCIDRs := extraAppCIDRs(suffixes); len(appCIDRs) > 0 {
				rules = append(rules, object{"ip_cidr": appCIDRs, "outbound": "proxy"})
			}
			final = "direct"
			route := object{"rule_set": []object{{"type": "inline", "tag": "selected", "rules": []object{{"domain_suffix": suffixes}}}}}
			return config(p, port, proxy, rules, final, route, req.PilotLogging)
		default:
			return nil, errors.New("неизвестный пресет")
		}
	default:
		return nil, errors.New("неизвестный режим маршрутизации")
	}
	return config(p, port, proxy, rules, final, object{}, req.PilotLogging)
}

func config(p *probe.DevicePassport, port int, proxy parsedProfile, rules []object, final string, route object, pilotLogging bool) ([]byte, error) {
	var inbounds []object
	autoDetect := false

	switch {
	case p.UseScopedPolicyTUN():
		// Policy-routed TUN (proven on Xiaomi AX6000 / MiWiFi 4.4.60 + pppoe-wan + ECM):
		// auto_route is disabled because our scoped iptables/nftables MARK + ip rule
		// routes only the chosen pilot IP or LAN into unblock0, and NAT REDIRECT sends
		// LAN DNS queries (:53) to dns-in (:7894).
		inbounds = []object{
			{
				"type":           "tun",
				"tag":            "traffic",
				"interface_name": probe.TunInterface,
				"address":        []string{TunAddress},
				"mtu":            1400,
				"auto_route":     false,
				"strict_route":   false,
				"stack":          "gvisor",
			},
			{
				"type":             "direct",
				"tag":              "dns-in",
				"listen":           "0.0.0.0",
				"listen_port":      DNSPort,
				"override_address": "1.1.1.1",
				"override_port":    53,
			},
			{
				"type":        "mixed",
				"tag":         "verify",
				"listen":      "127.0.0.1",
				"listen_port": CheckPort,
			},
		}
	case p.PreferPolicyTUN():
		// Standalone TUN fallback when firewall policy routing is unavailable.
		autoDetect = true
		inbounds = []object{
			{
				"type":                  "tun",
				"tag":                   "traffic",
				"interface_name":        "tun0",
				"address":               []string{"172.19.0.1/30"},
				"auto_route":            true,
				"strict_route":          true,
				"stack":                 "system",
				"route_exclude_address": []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32", proxy.ip.String() + "/32"},
			},
			{
				"type":        "mixed",
				"tag":         "verify",
				"listen":      "127.0.0.1",
				"listen_port": CheckPort,
			},
		}
	default:
		// TPROXY mode (listen 0.0.0.0 avoids martian drops on Linux 4.4).
		inbounds = []object{
			{
				"type":        "tproxy",
				"tag":         "traffic",
				"listen":      "0.0.0.0",
				"listen_port": port,
			},
			{
				"type":        "mixed",
				"tag":         "verify",
				"listen":      "127.0.0.1",
				"listen_port": CheckPort,
			},
		}
	}

	route["rules"], route["final"], route["auto_detect_interface"] = rules, final, autoDetect
	outbounds := []object{{"type": "direct", "tag": "direct"}}
	cfg := object{
		"log":      object{"disabled": true},
		"inbounds": inbounds,
		"dns": object{
			"servers":  []object{{"type": "https", "tag": "encrypted", "server": "1.1.1.1", "detour": "proxy"}},
			"final":    "encrypted",
			"strategy": "ipv4_only",
		},
		"route": route,
	}
	if pilotLogging {
		cfg["log"] = object{"level": "warn", "timestamp": true}
	}
	if proxy.wg {
		cfg["endpoints"] = []object{proxy.config}
	} else {
		outbounds = append(outbounds, proxy.config)
	}
	cfg["outbounds"] = outbounds
	return json.MarshalIndent(cfg, "", "  ")
}

type parsedProfile struct {
	config object
	ip     netip.Addr
	wg     bool
}

// Upstream returns the numeric address shared by the engine and firewall.
func Upstream(req engines.ConfigRequest) (netip.Addr, error) {
	p, err := profile(req)
	return p.ip, err
}

func profile(req engines.ConfigRequest) (parsedProfile, error) {
	if (req.WireGuard == "") == (req.ProxyURI == "") {
		return parsedProfile{}, errors.New("укажите один профиль прокси или WireGuard")
	}
	if req.WireGuard != "" {
		return parseWireGuard(req.WireGuard, req.UpstreamIP)
	}
	out, err := ParseProxyURI(req.ProxyURI)
	if err != nil {
		return parsedProfile{}, err
	}
	host := out["server"].(string)
	ip, err := endpointIP(host, req.UpstreamIP)
	if err != nil {
		return parsedProfile{}, err
	}
	if tls, ok := out["tls"].(object); ok && tls["server_name"] == "" {
		tls["server_name"] = host
	}
	out["server"] = ip.String()
	return parsedProfile{config: out, ip: ip}, nil
}

// ResolveUpstream pins a single IPv4 for the entire pilot while preserving the original TLS SNI.
func (*Engine) ResolveUpstream(ctx context.Context, req *engines.ConfigRequest) error {
	if req.UpstreamIP != "" {
		return nil
	}
	var host string
	if req.WireGuard != "" {
		for _, line := range strings.Split(req.WireGuard, "\n") {
			line, _, _ = strings.Cut(line, "#")
			key, value, ok := strings.Cut(line, "=")
			if ok && strings.TrimSpace(key) == "Endpoint" {
				if host != "" {
					return errors.New("в WireGuard должен быть один Endpoint")
				}
				host, _, _ = net.SplitHostPort(strings.TrimSpace(value))
			}
		}
		if !validHost(host) {
			return errors.New("некорректный Endpoint WireGuard")
		}
	} else {
		out, err := ParseProxyURI(req.ProxyURI)
		if err != nil {
			return err
		}
		host = out["server"].(string)
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Is4() {
		return nil
	}
	return resolveIPv4(ctx, req, host, net.DefaultResolver.LookupNetIP, dohIPv4)
}

func endpointIP(host, pinned string) (netip.Addr, error) {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		ip, err = netip.ParseAddr(pinned)
	} else if pinned != "" && pinned != host {
		return netip.Addr{}, errors.New("IP исключения должен совпадать с адресом профиля")
	}
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsLinkLocalUnicast() {
		return netip.Addr{}, errors.New("укажите IPv4 upstream для исключения из перехвата")
	}
	return ip, nil
}
