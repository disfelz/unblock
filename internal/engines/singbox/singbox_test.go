package singbox

import (
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/disfelz/unblock/internal/domains"
	"github.com/disfelz/unblock/internal/engines"
	"github.com/disfelz/unblock/internal/probe"
)

func TestGenerateConfig(t *testing.T) {
	const uuid = "123e4567-e89b-12d3-a456-426614174000"
	key := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	wgKey := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	base := "vless://" + uuid + "@test.example:443?"
	cases := []struct{ name, uri, wg, kind string }{
		{"reality", base + "security=reality&type=tcp&flow=xtls-rprx-vision&sni=test.example&pbk=" + key + "&sid=abcd", "", "vless"},
		{"ws", base + "security=tls&type=ws&path=%2Fedge&host=test.example", "", "vless"},
		{"grpc", base + "security=tls&type=grpc&serviceName=edge", "", "vless"},
		{"hy2", "hy2://pass@198.51.100.4:443?sni=test.example&obfs=salamander&obfs-password=another", "", "hysteria2"},
		{"hysteria2", "hysteria2://pass@198.51.100.4", "", "hysteria2"},
		{"trojan", "trojan://pass@198.51.100.4:443?sni=test.example", "", "trojan"},
		{"sip002", "ss://" + base64.RawURLEncoding.EncodeToString([]byte("aes-128-gcm:secret")) + "@198.51.100.4:8388", "", "shadowsocks"},
		{"legacy", "ss://" + base64.StdEncoding.EncodeToString([]byte("aes-128-gcm:secret@198.51.100.4:8388")), "", "shadowsocks"},
		{"wg", "", "[Interface]\nPrivateKey=" + wgKey + "\nAddress=10.4.0.2/32\n[Peer]\nPublicKey=" + wgKey + "\nAllowedIPs=0.0.0.0/0\nEndpoint=198.51.100.4:51820", "wireguard"},
	}
	for _, c := range cases {
		for _, mode := range []engines.RoutingMode{engines.ModeGlobal, engines.ModeSelective} {
			t.Run(c.name+"/"+string(mode), func(t *testing.T) {
				req := engines.ConfigRequest{Mode: mode, ProxyURI: c.uri, WireGuard: c.wg, UpstreamIP: "198.51.100.4", Preset: "blocked-only", DomainSuffixes: []string{"example.org"}}
				p := &probe.DevicePassport{HasTProxy: true}
				if mode == engines.ModeSelective {
					p.HasTProxy = false
					p.HasTun = true
				}
				data, err := New().GenerateConfig(p, req)
				if err != nil {
					t.Fatal(err)
				}
				var cfg object
				if err := json.Unmarshal(data, &cfg); err != nil {
					t.Fatal(err)
				}
				for _, field := range []string{"198.51.100.4/32", "hijack-dns", "ip_is_private", "encrypted", "\"type\": \"" + c.kind + "\""} {
					if !strings.Contains(string(data), field) {
						t.Errorf("missing %s", field)
					}
				}
				final := cfg["route"].(object)["final"]
				if (mode == engines.ModeGlobal && final != "proxy") || (mode == engines.ModeSelective && final != "direct") {
					t.Fatal("unexpected final route")
				}
				if mode == engines.ModeSelective && !strings.Contains(string(data), "192.168.0.0/16") {
					t.Fatal("TUN exclusions missing")
				}
				if bin := os.Getenv("UNBLOCK_SINGBOX_TEST"); bin != "" {
					path := filepath.Join(t.TempDir(), "config.json")
					if err := os.WriteFile(path, data, 0600); err != nil {
						t.Fatal(err)
					}
					if out, err := exec.Command(bin, "check", "-c", path).CombinedOutput(); err != nil {
						t.Fatalf("sing-box check: %v: %s", err, out)
					}
				}
			})
		}
	}
}

func TestInvalidProxyDoesNotEchoSecrets(t *testing.T) {
	for _, raw := range []string{
		"vless://test-secret@bad%zz:443",
		"trojan://test-secret@198.51.100.4?allowInsecure=1",
		"hy2://test-secret@198.51.100.4:65536",
		"ss://test-secret@198.51.100.4:8388/?plugin=obfs-local",
		"trojan://test-secret@198.51.100.4?sni=foo&sni=bar",
	} {
		_, err := ParseProxyURI(raw)
		if err == nil || strings.Contains(err.Error(), "test-secret") {
			t.Fatal("invalid URI accepted or error exposed credential")
		}
	}
}

func TestPresets(t *testing.T) {
	p := &probe.DevicePassport{HasTProxy: true}
	r := engines.ConfigRequest{ProxyURI: "trojan://dummy@198.51.100.4", Mode: engines.ModeSelective, Preset: "ru-direct"}
	data, err := New().GenerateConfig(p, r)
	if err != nil || !strings.Contains(string(data), ".xn--p1ai") {
		t.Fatal("missing ru-direct rule")
	}
	r.Preset = "blocked-only"
	if _, err := New().GenerateConfig(p, r); err == nil {
		t.Fatal("empty selected list accepted")
	}
	r.Mode = "invalid"
	if _, err := New().GenerateConfig(p, r); err == nil {
		t.Fatal("invalid mode accepted")
	}
}

func TestBlockedOnlyAddsAppCIDRs(t *testing.T) {
	for i, tc := range []struct{ name, trigger, cidr string }{
		{"Telegram", "t.me", "149.154.160.0/20"},
		{"Meta", "instagram.com", "157.240.0.0/16"},
		{"Roblox", "roblox.com", "128.116.0.0/17"},
		{"X", "x.com", "104.244.40.0/21"},
		{"unrelated", "example.org", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := New().GenerateConfig(&probe.DevicePassport{HasTProxy: true}, engines.ConfigRequest{
				Mode: engines.ModeSelective, Preset: "blocked-only", DomainSuffixes: []string{tc.trigger},
				ProxyURI: "trojan://fixture@198.51.100.4",
			})
			if err != nil {
				t.Fatal(err)
			}
			var config struct {
				Route struct {
					Rules []struct {
						Outbound string          `json:"outbound"`
						CIDRs    json.RawMessage `json:"ip_cidr"`
					} `json:"rules"`
				} `json:"route"`
			}
			if err := json.Unmarshal(data, &config); err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, rule := range config.Route.Rules {
				if rule.Outbound == "proxy" && len(rule.CIDRs) > 0 {
					var cidrs []string
					if err := json.Unmarshal(rule.CIDRs, &cidrs); err != nil {
						t.Fatal(err)
					}
					got = append(got, cidrs...)
				}
			}
			if tc.cidr == "" {
				if len(got) != 0 {
					t.Fatalf("unrelated domain added proxy CIDRs: %v", got)
				}
				return
			}
			if !slices.Contains(got, tc.cidr) || !slices.Equal(got, appCIDRGroups[i].cidrs) {
				t.Fatalf("CIDRs = %v, want %v including %s", got, appCIDRGroups[i].cidrs, tc.cidr)
			}
			for _, cidr := range got {
				if prefix, err := netip.ParsePrefix(cidr); err != nil || !prefix.Addr().Is4() {
					t.Errorf("invalid IPv4 CIDR %q", cidr)
				}
			}
		})
	}
}

func TestPilotMixedAndTransientLogging(t *testing.T) {
	data, err := New().GenerateConfig(&probe.DevicePassport{HasTProxy: true}, engines.ConfigRequest{
		Mode: engines.ModeGlobal, ProxyURI: "trojan://fixture@198.51.100.4", PilotLogging: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var config map[string]json.RawMessage
	if err := json.Unmarshal(data, &config); err != nil {
		t.Fatal(err)
	}
	log := string(config["log"])
	if !strings.Contains(string(config["inbounds"]), `"type": "mixed"`) || !strings.Contains(log, `"level": "warn"`) || strings.Contains(log, `"output"`) {
		t.Fatalf("unexpected pilot configuration: inbound=%s log=%s", config["inbounds"], log)
	}
	if bin := os.Getenv("UNBLOCK_SINGBOX_TEST"); bin != "" {
		path := filepath.Join(t.TempDir(), "pilot.json")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(bin, "check", "-c", path).CombinedOutput(); err != nil {
			t.Fatalf("sing-box check: %v: %s", err, out)
		}
	}

}

func TestIpsetSelectiveConfig(t *testing.T) {
	for _, tc := range []struct {
		name, preset          string
		mode                  engines.RoutingMode
		pilot, hasIPSet, want bool
	}{
		{"permanent", "blocked-only", engines.ModeSelective, false, true, true},
		{"pilot", "blocked-only", engines.ModeSelective, true, true, false},
		{"unsupported", "blocked-only", engines.ModeSelective, false, false, false},
		{"ru-direct", "ru-direct", engines.ModeSelective, false, true, false},
		{"global", "", engines.ModeGlobal, false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &probe.DevicePassport{
				OSType: probe.OSMiWiFiStock, Firewall: probe.FirewallIptables, HasIP: true, HasTun: true,
				HasIpset: tc.hasIPSet, HasXtSet: true, HasDnsmasqIpset: true, DnsmasqConfDir: "/tmp/dnsmasq.d",
			}
			data, err := New().GenerateConfig(p, engines.ConfigRequest{
				Mode: tc.mode, Preset: tc.preset, PilotLogging: tc.pilot, UseIpset: true,
				ProxyURI: "trojan://synthetic@198.51.100.4:443", DomainSuffixes: []string{" *.Telegram.org. "},
			})
			if err != nil {
				t.Fatal(err)
			}
			var cfg struct {
				Inbounds []object
				DNS      object
				Route    object
			}
			if err := json.Unmarshal(data, &cfg); err != nil {
				t.Fatal(err)
			}
			tun, dns := cfg.Inbounds[0], cfg.Inbounds[1]
			if !tc.want {
				if tun["stack"] != "gvisor" || dns["listen"] != "0.0.0.0" {
					t.Fatalf("legacy inbounds changed: %v", cfg.Inbounds)
				}
				if tc.preset == "blocked-only" && (cfg.Route["rule_set"] == nil || cfg.Route["final"] != "direct") {
					t.Fatalf("legacy blocked-only route changed: %v", cfg.Route)
				}
				return
			}
			if tun["stack"] != "system" || tun["mtu"] != float64(1400) ||
				dns["listen"] != "127.0.0.1" || dns["listen_port"] != float64(DNSPort) {
				t.Fatalf("unexpected ipset inbounds: %v", cfg.Inbounds)
			}
			server := cfg.DNS["servers"].([]any)[0].(map[string]any)
			if server["type"] != "https" || server["server"] != "1.1.1.1" || server["detour"] != "proxy" || cfg.DNS["strategy"] != "ipv4_only" {
				t.Fatalf("unexpected DNS configuration: %v", cfg.DNS)
			}
			if len(cfg.Route["rules"].([]any)) != 4 || cfg.Route["rule_set"] != nil || cfg.Route["final"] != "proxy" {
				t.Fatalf("unexpected ipset route: %v", cfg.Route)
			}
			if bin := os.Getenv("UNBLOCK_SINGBOX_TEST"); bin != "" {
				path := filepath.Join(t.TempDir(), "config.json")
				if err := os.WriteFile(path, data, 0600); err != nil {
					t.Fatal(err)
				}
				if out, err := exec.Command(bin, "check", "-c", path).CombinedOutput(); err != nil {
					t.Fatalf("sing-box check: %v: %s", err, out)
				}
			}
		})
	}
}

func TestPolicyRoutedTUNConfigForAX6000(t *testing.T) {
	p := &probe.DevicePassport{
		OSType:         probe.OSMiWiFiStock,
		HasTProxy:      true,
		HasTun:         true,
		HasIP:          true,
		Firewall:       probe.FirewallIptables,
		OffloadModules: []string{"ecm", "shortcut_fe"},
	}
	data, err := New().GenerateConfig(p, engines.ConfigRequest{
		Mode:     engines.ModeSelective,
		Preset:   "ru-direct",
		ProxyURI: "trojan://fixture@198.51.100.4:443",
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	for _, want := range []string{`"interface_name": "unblock0"`, `"198.18.42.1/30"`, `"auto_route": false`, `"tag": "dns-in"`, `"listen_port": 7894`, `"auto_detect_interface": false`} {
		if !strings.Contains(s, want) {
			t.Errorf("policy-routed TUN config missing %s", want)
		}
	}
}

func TestVLESSALPNParsingAndDefaultBlockedList(t *testing.T) {
	out, err := ParseProxyURI("vless://123e4567-e89b-12d3-a456-426614174000@198.51.100.4:443?encryption=none&flow=xtls-rprx-vision&type=tcp&security=tls&sni=test.example&fp=chrome&alpn=http%2F1.1")
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg, ok := out["tls"].(object)
	if !ok {
		t.Fatal("missing tls object")
	}
	alpns, ok := tlsCfg["alpn"].([]string)
	if !ok || len(alpns) != 1 || alpns[0] != "http/1.1" {
		t.Fatalf("expected alpn [http/1.1], got %#v", tlsCfg["alpn"])
	}

	p := &probe.DevicePassport{OSType: probe.OSMiWiFiStock, HasTun: true, HasIP: true, Firewall: probe.FirewallIptables}
	data, err := New().GenerateConfig(p, engines.ConfigRequest{
		Mode:           engines.ModeSelective,
		Preset:         "blocked-only",
		DomainSuffixes: domains.DefaultList(),
		ProxyURI:       "trojan://fixture@198.51.100.4:443",
	})
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	for _, want := range []string{`"discord.com"`, `"cloudflare.com"`, `"workers.dev"`, `"final": "direct"`} {
		if !strings.Contains(s, want) {
			t.Errorf("blocked-only config missing %s", want)
		}
	}
}
