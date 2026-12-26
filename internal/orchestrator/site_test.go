package orchestrator

import (
	"context"
	"encoding/json"
	"github.com/disfelz/unblock/internal/engines"
	"github.com/disfelz/unblock/internal/engines/singbox"
	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
	"io"
	"strings"
	"testing"
)

type siteFixture struct {
	permFixture
	calls int
}

func (f *siteFixture) Run(_ context.Context, cmd string, body io.Reader) (*transport.ExecResult, error) {
	f.calls++
	data, _ := io.ReadAll(body)
	text := string(data)
	out := "config=1\nrules=1\n"
	if strings.Contains(text, "nslookup ") {
		out = "Server: 127.0.0.1\nAddress: 127.0.0.1#53\nName: api.medal.tv\nAddress 1: 192.0.2.4\nAddress: 2001:db8::1\nAddress: 192.0.2.4\nAddress: garbage\n"
	}
	if strings.Contains(text, "ip -4 route get") {
		out = "192.0.2.4 dev unblock0\nmember=1\n"
	}
	return &transport.ExecResult{Stdout: out}, nil
}

func TestInspectSite(t *testing.T) {
	f := &siteFixture{permFixture: permFixture{files: map[string][]byte{
		domainTestBase + "/permanent.json": []byte(`{"mode":"selective","preset":"blocked-only","mechanism":"tun_iptables","ipset_mode":true}`),
		domainTestBase + "/domains.txt":    []byte("medal.tv\n"),
	}}}
	p := &probe.DevicePassport{PersistentDir: domainTestBase, PermanentInstalled: true}
	if _, err := inspectSite(t.Context(), f, p, "a.org;bad"); err == nil || f.calls != 0 {
		t.Fatal("unvalidated input")
	}
	d, err := inspectSite(t.Context(), f, p, "api.medal.tv")
	if err != nil || len(d.Addresses) != 2 || d.Addresses[0].Route != "unblock" || d.Addresses[0].IPSet == nil || !*d.Addresses[0].IPSet || d.Addresses[1].IPSet != nil || d.Matches == nil || !*d.Matches || d.Health != nil {
		t.Fatal(d, err)
	}
	if len(lookupAnswers("Server: 127.0.0.1\nAddress: 127.0.0.1\n")) != 0 {
		t.Error("resolver attributed to site")
	}
}

func TestSwitchLeavesDomainsAndModeAlone(t *testing.T) {
	p := &probe.DevicePassport{PersistentDir: domainTestBase, PermanentInstalled: true, HasFlock: true, IsRoot: true, HasTProxy: true}
	old, err := singbox.New().GenerateConfig(p, engines.ConfigRequest{ProxyURI: "trojan://synthetic@192.0.2.1:443", Mode: "selective", Preset: "blocked-only", DomainSuffixes: []string{"medal.tv", "api.medal.tv", "cdn.medal.tv"}})
	if err != nil {
		t.Fatal(err)
	}
	const rule = "iptables -w 2 -t mangle -A UNBLOCK -d 192.0.2.1/32 -j RETURN || exit 75\n"
	for _, tc := range []struct {
		name, rules string
		fail        bool
	}{{"valid", rule, false}, {"changed", "unrecognised", true}} {
		f := &domainUpdateFixture{permFixture: permFixture{files: map[string][]byte{domainTestBase + "/config.json": old,
			domainTestBase + "/rules-up.sh":    []byte(tc.rules),
			domainTestBase + "/permanent.json": []byte(`{"base":"/data/unblock","mechanism":"iptables","storage_strategy":"persistent_raw","engine_version":"1.12.25"}`)}, modes: map[string]string{}}}
		// This fixture omits tunnel_https_ok, which must never be treated as success.
		_, err := switchInstalled(t.Context(), f, p, engines.ConfigRequest{ProxyURI: "trojan://replacement@192.0.2.2:8443"})
		if err == nil {
			t.Fatal("incomplete verification accepted")
		}
		if tc.fail {
			if len(f.modes) > 0 {
				t.Error("staged before validating rules")
			}
			continue
		}
		if len(f.modes) != 5 || strings.Contains(f.script, "replacement") || !strings.Contains(f.script, "strict_checks=1") {
			t.Fatal("missing switch transaction", err)
		}
		for file := range f.modes {
			data := string(f.files[file])
			if strings.HasSuffix(file, "/config.json.new") {
				var parsed map[string]any
				if json.Unmarshal([]byte(data), &parsed) != nil || strings.Contains(data, "synthetic") || strings.Contains(data, "192.0.2.1") || !strings.Contains(data, "192.0.2.2/32") || !strings.Contains(data, "cdn.medal.tv") || !strings.Contains(data, "replacement") {
					t.Fatal("lost domains or retained old server")
				}
			}
			if strings.HasSuffix(file, "/rules-up.sh.new") && !strings.Contains(data, "192.0.2.2/32") {
				t.Fatal("firewall exclusion not updated")
			}
		}
	}
}
