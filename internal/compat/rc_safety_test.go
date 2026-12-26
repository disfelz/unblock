package compat

import (
	"github.com/disfelz/unblock/internal/probe"
	"testing"
)

func TestUnscopedTunNotInstallable(t *testing.T) {
	p := &probe.DevicePassport{OSType: probe.OSGenericLinux, UserspaceArch: "linux/arm64", IsRoot: true, HasTun: true, HasIP: true, HasFlock: true, TotalRAMMB: 512, PersistentDir: "/opt/unblock", PersistentFreeMB: 256, TmpFreeMB: 256}
	rep := Evaluate(p, "generic_linux", true, testManifest())
	if rep.Supported || rep.CanPersist || rep.Mechanism != "none" {
		t.Fatalf("unscoped TUN allowed: %+v", rep)
	}
	p.Firewall = probe.FirewallNftables
	rep = Evaluate(p, "generic_linux", true, testManifest())
	if !rep.Supported || !rep.CanPersist || rep.Mechanism != "tun_nftables" {
		t.Fatalf("scoped TUN blocked: %+v", rep)
	}
}
