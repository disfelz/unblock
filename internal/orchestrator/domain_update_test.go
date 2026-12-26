package orchestrator

import (
	"context"
	"encoding/json"
	"io"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/disfelz/unblock/internal/drivers/all"
	"github.com/disfelz/unblock/internal/engines/singbox"
	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
)

const domainTestBase = "/data/unblock"
const domainTestConfig = `{"outbounds":[{"tag":"proxy","password":"fixture"}],"route":{"final":"direct","rules":[{"rule_set":"selected","outbound":"proxy"}],"rule_set":[{"type":"inline","tag":"selected","rules":[{"domain_suffix":["example.org"]}]}]}}`

func TestReadInstalledDomains(t *testing.T) {
	for _, tc := range []struct {
		file, content string
		reject        bool
	}{
		{"domains.txt", "Example.ORG.\nexample.org\n", false},
		{"dnsmasq-unblock.conf", "server=/example.org/127.0.0.1#7894\nipset=/example.org/unblock\nipset=/other.example/other\n", false},
		{"config.json", domainTestConfig, false},
		{"config.json", `{"route":{"final":"proxy"}}`, true},
	} {
		t.Run(tc.file+tc.content[:1], func(t *testing.T) {
			fx := &permFixture{files: map[string][]byte{
				path.Join(domainTestBase, "permanent.json"): []byte(`{"mechanism":"tun_iptables"}`),
				path.Join(domainTestBase, tc.file):          []byte(tc.content),
			}}
			result, err := readInstalledDomains(t.Context(), fx, &probe.DevicePassport{PersistentDir: domainTestBase})
			if tc.reject {
				if err == nil {
					t.Fatal("global mode accepted")
				}
				return
			}
			if err != nil || !slices.Equal(result, []string{"example.org"}) {
				t.Fatalf("domains = %v, %v", result, err)
			}
		})
	}
}

type domainUpdateFixture struct {
	permFixture
	script string
	code   int
}

func (f *domainUpdateFixture) Run(ctx context.Context, cmd string, in io.Reader) (*transport.ExecResult, error) {
	if cmd != "sh -s" {
		return f.permFixture.Run(ctx, cmd, in)
	}
	body, err := io.ReadAll(in)
	if err != nil {
		return nil, err
	}
	f.script = string(body)
	return &transport.ExecResult{ExitCode: f.code, Stdout: "service_running=1\ndirect_https_ok=1\n"}, nil
}

func TestUpdateDomainsStagesOnlyConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name string
		hot  bool
		code int
	}{{"ipset", true, 0}, {"ipset-failed", true, 84}, {"classic", false, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			meta := permanentMeta{Mechanism: "tun_iptables", IpsetMode: tc.hot}
			raw, err := json.Marshal(meta)
			if err != nil {
				t.Fatal(err)
			}
			f := &domainUpdateFixture{code: tc.code, permFixture: permFixture{modes: map[string]string{}, files: map[string][]byte{
				path.Join(domainTestBase, "permanent.json"): raw, path.Join(domainTestBase, "config.json"): []byte(domainTestConfig),
			}}}
			p := &probe.DevicePassport{PersistentDir: domainTestBase, IsRoot: true, HasFlock: true, Firewall: probe.FirewallIptables, HasIP: true, HasTun: true, HasIpset: true, HasXtSet: true, HasDnsmasqIpset: true, DnsmasqConfDir: "/tmp/dnsmasq.d"}
			o := New(all.DefaultRegistry(), singbox.New(), singbox.Upstream, nil)
			result, err := o.updateDomains(t.Context(), f, p, []string{"roblox.com"})
			if tc.code != 0 {
				if err == nil || !strings.Contains(err.Error(), "код 84") {
					t.Fatalf("result=%+v err=%v", result, err)
				}
			} else if err != nil || result.HotReload != tc.hot || !result.Verify.ServiceRunning || result.DomainCount != 1 || result.StaticCIDRCount == 0 {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			uploaded := map[string]string{}
			for file, mode := range f.modes {
				if mode != "0600" {
					t.Fatalf("%s mode %s", file, mode)
				}
				uploaded[path.Base(file)] = string(f.files[file])
			}
			if uploaded["domains.txt.new"] != "roblox.com\n" || !strings.Contains(uploaded["permanent.json.new"], `"domain_count": 1`) || !strings.Contains(uploaded["permanent.json.new"], "updated_at_utc") {
				t.Fatalf("missing domain state")
			}
			if tc.hot {
				if len(uploaded) != 5 || !strings.Contains(f.script, "ipset swap unblock_new unblock") || !strings.Contains(uploaded["dnsmasq-unblock.conf.new"], "ipset=/roblox.com/unblock") || !strings.Contains(uploaded["ipset-static.restore.new"], "add unblock ") {
					t.Fatal("missing hot update artifacts")
				}
			} else if len(uploaded) != 5 || !strings.Contains(uploaded["config.json.new"], "roblox.com") || !strings.Contains(f.script, `"$BASE/stop.sh"`) {
				t.Fatal("missing classic update artifacts")
			}
		})
	}
}

func TestCheckedUpdateRejectsStaleBeforeWriting(t *testing.T) {
	f := &domainUpdateFixture{permFixture: permFixture{modes: map[string]string{}, files: map[string][]byte{
		path.Join(domainTestBase, "permanent.json"): []byte(`{"mechanism":"tun_iptables"}`),
		path.Join(domainTestBase, "domains.txt"):    []byte("example.org\nmedal.tv\n"),
	}}}
	p := &probe.DevicePassport{PersistentDir: domainTestBase, IsRoot: true, HasFlock: true}
	o := New(all.DefaultRegistry(), singbox.New(), singbox.Upstream, nil)
	_, err := o.updateDomainsWithBaseline(t.Context(), f, p, []string{"example.org", "new.example"}, []string{"example.org"})
	if err == nil || !strings.Contains(err.Error(), "изменился") || len(f.modes) != 0 || f.script != "" {
		t.Fatalf("stale edit was not rejected before writes: %v", err)
	}
}

func TestCheckedUpdateStagesExactSource(t *testing.T) {
	f := &domainUpdateFixture{permFixture: permFixture{modes: map[string]string{}, files: map[string][]byte{
		path.Join(domainTestBase, "permanent.json"): []byte(`{"mechanism":"tun_iptables"}`),
		path.Join(domainTestBase, "config.json"):    []byte(domainTestConfig),
		path.Join(domainTestBase, "domains.txt"):    []byte("Example.ORG.\nmedal.tv\n"),
	}}}
	p := &probe.DevicePassport{PersistentDir: domainTestBase, IsRoot: true, HasFlock: true}
	o := New(all.DefaultRegistry(), singbox.New(), singbox.Upstream, nil)
	_, err := o.updateDomainsWithBaseline(t.Context(), f, p, []string{"example.org", "medal.tv", "new.example"}, []string{"medal.tv", "example.org"})
	if err != nil {
		t.Fatal(err)
	}
	var exact, name string
	for file := range f.modes {
		switch path.Base(file) {
		case "domain-source.expected":
			exact = string(f.files[file])
		case "domain-source.name":
			name = string(f.files[file])
		}
	}
	if name != "domains.txt\n" || exact != "Example.ORG.\nmedal.tv\n" || !strings.Contains(f.script, "domain-source.expected") {
		t.Fatalf("missing source guard; name=%q source=%q", name, exact)
	}
}

func TestCheckedUpdateRequiresBaseline(t *testing.T) {
	o := New(all.DefaultRegistry(), singbox.New(), singbox.Upstream, nil)
	_, err := o.UpdateDomainsChecked(t.Context(), transport.Config{}, []string{"example.org"}, nil)
	if err == nil || !strings.Contains(err.Error(), "прочитайте") {
		t.Fatalf("missing baseline not rejected: %v", err)
	}
}
