package drivers_test

import (
	"github.com/disfelz/unblock/internal/drivers"
	"github.com/disfelz/unblock/internal/drivers/all"
	"github.com/disfelz/unblock/internal/probe"
	"net/netip"
	"strings"
	"testing"
)

// Exercise each registry branch with a narrowly scoped pilot and bad fixtures.
// No generated command is executed against the host or a router.
func TestRCScopedPilotFixtures(t *testing.T) {
	for _, p := range []probe.DevicePassport{
		{OSType: probe.OSMiWiFiStock, Model: "RA72", FirmwareVersion: "1.0.122", Firewall: probe.FirewallIptables, HasTun: true},
		{OSType: probe.OSOpenWrt, Firewall: probe.FirewallNftables, HasTun: true},
		{OSType: probe.OSKeeneticEntware, Firewall: probe.FirewallIptables, HasTun: true, HasEntware: true},
		{OSType: probe.OSAsuswrt, Firewall: probe.FirewallIptables, HasTProxy: true},
		{OSType: probe.OSGenericLinux, Firewall: probe.FirewallNftables, HasTProxy: true},
	} {
		t.Run(string(p.OSType), func(t *testing.T) {
			p.HasIP = true
			p.LANInterface = "br-test"
			driver, e := all.DefaultRegistry().Resolve(&p)
			if e != nil {
				t.Fatal(e)
			}
			n := drivers.Network{Upstream: netip.MustParseAddr("203.0.113.8"), Pilot: netip.MustParseAddr("192.168.10.2"), Port: 7893}
			plan, e := driver.Plan(&p, n)
			if e != nil {
				t.Fatal(e)
			}
			up, down := plan.Files["rules-up.sh"], plan.Files["rules-down.sh"]
			for _, s := range []string{n.Upstream.String(), n.Pilot.String(), p.LANInterface, "pilot-armed", "exit 71", "rules-down.sh", "route-owned", "rule-owned"} {
				if !strings.Contains(up, s) {
					t.Errorf("missing activation guard %q", s)
				}
			}
			for _, s := range []string{"rules-owned", "rule-owned", "route-owned", "exit 45", "exit 46"} {
				if !strings.Contains(down, s) {
					t.Errorf("missing rollback guard %q", s)
				}
			}
			for _, s := range []string{"ip -4 route flush", "iptables -F\n", "nft flush ruleset", "ip rule flush", "ip -4 rule flush", "ip route replace default", "wan restart", "network restart"} {
				if strings.Contains(up+down, s) {
					t.Errorf("unsafe global operation %q", s)
				}
			}
			for _, edit := range []func(*drivers.Network){
				func(x *drivers.Network) { x.Pilot = x.Upstream }, func(x *drivers.Network) { x.Pilot = netip.MustParseAddr("fd00::1") },
				func(x *drivers.Network) { x.LANInterface = "br0; reboot" }, func(x *drivers.Network) { x.Port = 65536 },
				func(x *drivers.Network) { x.Upstream = netip.MustParseAddr("127.0.0.1") },
			} {
				bad := n
				edit(&bad)
				if generated, e := driver.Plan(&p, bad); e == nil || len(generated.Files) > 0 {
					t.Fatal("generated unsafe plan", bad)
				}
			}
			p.HasTun = false
			p.HasTProxy = false
			if _, e := driver.Plan(&p, n); e == nil {
				t.Fatal("accepted without TUN or TPROXY")
			}
		})
	}
}
