package compat

import (
	"testing"

	"github.com/disfelz/unblock/internal/artifacts"
	"github.com/disfelz/unblock/internal/probe"
)

func testManifest() artifacts.Engine {
	return artifacts.Engine{
		Version:  "1.12.25",
		MinFlash: 12,
		MinRAM:   64,
		Artifacts: map[string]artifacts.Asset{
			"linux/arm64":  {URL: "https://github.com/SagerNet/sing-box/releases/download/v1.12.25/a.tar.gz", Member: "a/sing-box"},
			"linux/armv7":  {URL: "https://github.com/SagerNet/sing-box/releases/download/v1.12.25/b.tar.gz", Member: "b/sing-box"},
			"linux/mipsle": {URL: "https://github.com/SagerNet/sing-box/releases/download/v1.12.25/c.tar.gz", Member: "c/sing-box"},
		},
	}
}

func TestEvaluateMiWiFiPolicyTUN(t *testing.T) {
	p := &probe.DevicePassport{
		Host:             "192.168.31.1",
		OSType:           probe.OSMiWiFiStock,
		Model:            "RA72",
		FirmwareVersion:  "1.0.122",
		KernelArch:       "aarch64",
		UserspaceArch:    "linux/arm64",
		IsRoot:           true,
		LANInterface:     "br-lan",
		Firewall:         probe.FirewallIptables,
		PersistentDir:    "/data/unblock",
		PersistentFreeMB: 19,
		TmpFreeMB:        189,
		TotalRAMMB:       385,
		HasTProxy:        true,
		HasTun:           true,
		HasIP:            true,
		HasFlock:         true,
		HasGzip:          true,
		OffloadModules:   []string{"ecm", "shortcut_fe"},
	}
	rep := Evaluate(p, "miwifi_stock", true, testManifest())
	if !rep.Supported || !rep.CanPersist || rep.Tier != "full" {
		t.Fatalf("expected full support, got %+v", rep)
	}
	if rep.StorageStrategy != artifacts.PersistentGzip || rep.Mechanism != "tun_iptables" {
		t.Fatalf("expected tun_iptables + gzip, got %+v", rep)
	}
}

func TestEvaluateTunFallback(t *testing.T) {
	p := &probe.DevicePassport{
		Host:             "192.168.1.1",
		OSType:           probe.OSKeeneticEntware,
		Model:            "KN-1011",
		KernelArch:       "mips",
		UserspaceArch:    "linux/mipsle",
		IsRoot:           true,
		LANInterface:     "br0",
		Firewall:         probe.FirewallIptables,
		PersistentDir:    "/opt/etc/unblock",
		PersistentFreeMB: 120,
		TmpFreeMB:        64,
		TotalRAMMB:       256,
		HasTProxy:        false,
		HasTun:           true,
		HasIP:            true,
		HasFlock:         true,
	}
	rep := Evaluate(p, "keenetic_entware", true, testManifest())
	if !rep.Supported || !rep.CanPersist || rep.Mechanism != "tun_iptables" || rep.LANInterface != "br0" {
		t.Fatalf("expected tun_iptables support, got %+v", rep)
	}
}

func TestEvaluateUnsupportedNonRoot(t *testing.T) {
	p := &probe.DevicePassport{
		Host:             "192.168.0.1",
		OSType:           probe.OSUnknown,
		KernelArch:       "aarch64",
		UserspaceArch:    "unknown",
		IsRoot:           false,
		TotalRAMMB:       32,
		PersistentFreeMB: 2,
		TmpFreeMB:        4,
	}
	rep := Evaluate(p, "", false, testManifest())
	if rep.Supported || rep.CanPersist || rep.Tier != "unsupported" || len(rep.Blockers) < 4 {
		t.Fatalf("expected unsupported with blockers, got %+v", rep)
	}
}
