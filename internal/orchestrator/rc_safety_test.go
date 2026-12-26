package orchestrator

import (
	"github.com/disfelz/unblock/internal/probe"
	"testing"
)

func TestPilotRequiresScopedTun(t *testing.T) {
	p := &probe.DevicePassport{IsRoot: true, HasTun: true, HasIP: true, HasFlock: true, UserspaceArch: "linux/arm64"}
	if len(pilotBlockers(p)) == 0 {
		t.Fatal("unscoped TUN would redirect more than one device")
	}
	p.Firewall = probe.FirewallIptables
	if blockers := pilotBlockers(p); len(blockers) != 0 {
		t.Fatal(blockers)
	}
}
