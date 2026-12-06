package probe

import (
	"strings"
	"testing"
)

// Reconstructed from the project hardware reports. These are sanitized parser
// fixtures, not a byte-for-byte capture of the new SSH probe.
const xiaomi = `===UNAME_M===
aarch64
===UNAME_R===
4.4.60
===OS_RELEASE===
ID=openwrt
VERSION_ID=18.06-SNAPSHOT
===XIAOMI_VER===
config core 'version'
  option ROM '1.0.122'
  option HARDWARE 'RA72'
===NVRAM_MODEL===
Xiaomi Router AX6000
===DF_DATA===
/dev/ubi0_1 32768 21000 9524 70% /data
===MEMTOTAL===
480000
===HAS_IPT===
1
===HAS_TUN===
1
===HAS_TPROXY===
1
===ELF_HEADERS===
hex 7f454c460201010000000000000000000200b700
===END===
`

const openwrt = `===UNAME_M===
aarch64
===UNAME_R===
6.12.51
===OS_RELEASE===
NAME="OpenWrt"
ID="openwrt"
VERSION_ID="25.12.0"
===BOARD_NAME===
example,openwrt-test
===DF_OVERLAY===
overlayfs:/overlay 120000 0 110000 0% /overlay
===DF_TMP===
tmpfs 65536 0 65000 0% /tmp
===HAS_NFT===
1
===ELF_HEADERS===
hex 7f454c4601010100000000000000000002002800
===END===`

func TestParse(t *testing.T) {
	p, err := Parse("192.168.31.1", xiaomi)
	if err != nil || p.Model != "RA72" || p.OSType != OSMiWiFiStock || p.FirmwareVersion != "1.0.122" || p.UserspaceArch != "linux/arm64" || p.PersistentFreeMB != 9 || p.Firewall != FirewallIptables || !p.HasTProxy {
		t.Fatalf("unexpected RA72 passport: %+v %v", p, err)
	}
	p, err = Parse("192.168.1.1", openwrt)
	if err != nil || p.UserspaceArch != "linux/armv7" || p.OSType != OSOpenWrt || p.Firewall != FirewallNftables || p.FirmwareVersion != "25.12.0" || p.TmpFreeMB != 63 {
		t.Fatalf("unexpected OpenWrt passport: %+v %v", p, err)
	}
	p, err = Parse("192.168.1.1", strings.Replace(openwrt, "7f454c4601010100000000000000000002002800", "", 1))
	if err != nil || p.UserspaceArch != "unknown" {
		t.Fatal("unobserved ELF should stay unknown")
	}
	if _, err := Parse("192.168.1.1", strings.Replace(openwrt, "===END===", "", 1)); err == nil {
		t.Fatal("accepted incomplete report")
	}
}

func TestParseExistingStorage(t *testing.T) {
	const sizes = "===EXISTING_PERSISTENT===\n32768 /etc/unblock\n14336 /data/unblock\n===EXISTING_TMP===\n18432 /tmp/unblock-bin\n"
	for _, installed := range []bool{false, true} {
		data := sizes
		if installed {
			data += "===PERMANENT_INSTALLED===\n1\n"
		}
		p, err := Parse("192.168.31.1", strings.Replace(xiaomi, "===END===", data+"===END===", 1))
		if err != nil {
			t.Fatal(err)
		}
		if installed {
			if p.ExistingPersistentMB != 14 || p.ExistingTmpMB != 18 {
				t.Fatalf("unexpected installed footprint: persistent=%d tmp=%d", p.ExistingPersistentMB, p.ExistingTmpMB)
			}
		} else if p.ExistingPersistentMB != 0 || p.ExistingTmpMB != 0 {
			t.Fatalf("credited footprint without a permanent installation: %+v", p)
		}
	}
}

func TestIpsetSelectivePassport(t *testing.T) {
	const capabilities = "===HAS_IP===\n1\n===HAS_IPSET===\n1\n===HAS_XT_SET===\n1\n===HAS_DNSMASQ_IPSET===\n1\n===DNSMASQ_CONF_DIR===\n/tmp/dnsmasq.d\n"
	for _, tc := range []struct {
		name, from, to string
		want           bool
	}{
		{"complete", "", "", true},
		{"missing-ipset", "===HAS_IPSET===\n1", "===HAS_IPSET===\n0", false},
		{"missing-xt-set", "===HAS_XT_SET===\n1", "===HAS_XT_SET===\n0", false},
		{"no-ipset-in-dnsmasq", "===HAS_DNSMASQ_IPSET===\n1", "===HAS_DNSMASQ_IPSET===\n0", false},
		{"directory-traversal", "/tmp/dnsmasq.d", "/tmp/../etc/dnsmasq.d", false},
		{"ambiguous-directory", "/tmp/dnsmasq.d", "/tmp/dnsmasq.d\n/etc/other", false},
		{"not-policy-tun", "===HAS_IP===\n1", "===HAS_IP===\n0", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.Replace(xiaomi, "===END===", capabilities+"===END===", 1)
			if tc.from != "" {
				raw = strings.Replace(raw, tc.from, tc.to, 1)
			}
			p, err := Parse("192.168.31.1", raw)
			if err != nil {
				t.Fatal(err)
			}
			if p.SupportsIpsetSelective() != tc.want {
				t.Fatalf("unexpected capabilities: %+v", p)
			}
		})
	}
}

func TestELFEncodingsAndConflicts(t *testing.T) {
	const arm64 = "7f454c460201010000000000000000000200b700"
	const arm32 = "7f454c4601010100000000000000000002002800"
	const octal = "177 105 114 106 002 001 001 000 000 000 000 000 000 000 000 000 002 000 267 000"
	for _, tc := range []struct{ headers, want string }{
		{"hex " + arm64, "linux/arm64"},
		{"oct " + octal, "linux/arm64"},
		{"b64 f0VMRgIBAQAAAAAAAAAAAAIAtwA=", "linux/arm64"},
		{"hex " + arm64 + "\nhex " + arm32, "unknown"},
		{"hex 0000" + arm64[4:], "unknown"},
		{"hex " + arm64[:38], "unknown"},
		{"hex " + arm64[:10] + "02" + arm64[12:], "unknown"},
	} {
		if got := detectUserspace("aarch64", tc.headers); got != tc.want {
			t.Errorf("%q => %q; want %q", tc.headers, got, tc.want)
		}
	}
}

func TestPilotNetworkState(t *testing.T) {
	for input, want := range map[string]string{
		"rule clear\nroute clear\nfirewall clear":         "clear",
		"rule clear\nroute matches_pilot\nfirewall clear": "present",
		"rule other\nroute clear\nfirewall unknown":       "present",
		"rule clear\nroute clear\nfirewall present":       "present",
		"rule clear\nroute unknown\nfirewall clear":       "unknown",
		"": "unknown",
	} {
		raw := strings.Replace(xiaomi, "===END===", "===PILOT_NETWORK_EVIDENCE===\n"+input+"\n===END===", 1)
		p, err := Parse("192.168.31.1", raw)
		if err != nil || p.PilotNetworkState != want {
			t.Fatalf("state %q => %+v %v", input, p, err)
		}
		if strings.Contains(input, "route matches_pilot") && p.PilotNetworkEvidence.Route != "matches_pilot" {
			t.Fatal("missing route selector match")
		}
	}
}

func TestPilotLockHoldersOnlyAcceptSafeFields(t *testing.T) {
	parsed := parsePilotLockHolders("123 log_reader\n234 sing_box\n1 log_reader\n-2 unknown\n345 token=secret\n456 unknown extra\n567 unknown\n")
	if len(parsed) != 3 || parsed[0].PID != 123 || parsed[0].Role != "log_reader" || parsed[1].Role != "sing_box" || parsed[2].Role != "unknown" {
		t.Fatalf("holders: %+v", parsed)
	}
}

func TestParseUniversalRouters(t *testing.T) {
	keenetic := `===UID===
0
===UNAME_M===
mips
===UNAME_R===
4.9-ndm-5
===ENTWARE===
Entware 2025
===BOARD_NAME===
Keenetic-Peak
===DF_OPT===
/dev/sda1 200000 10000 190000 5% /opt
===DF_TMP===
tmpfs 65536 0 65536 0% /tmp
===MEMTOTAL===
262144
===HAS_IPT===
1
===HAS_TUN===
1
===HAS_IP===
1
===HAS_FLOCK===
1
===IP_ADDRS===
lo 127.0.0.1
br0 192.168.1.1
===ELF_HEADERS===
hex 7f454c4601010100000000000000000002000800
===END===
`
	p, err := Parse("192.168.1.1", keenetic)
	if err != nil {
		t.Fatal(err)
	}
	if p.OSType != OSKeeneticEntware || p.LANInterface != "br0" || p.UserspaceArch != "linux/mipsle" || p.PersistentDir != "/opt/etc/unblock" || !p.IsRoot || !p.UseScopedPolicyTUN() {
		t.Fatalf("unexpected keenetic passport: %+v", p)
	}
	nonRoot := strings.Replace(keenetic, "===UID===\n0", "===UID===\n1000", 1)
	p2, err := Parse("192.168.1.1", nonRoot)
	if err != nil || p2.IsRoot {
		t.Fatalf("expected non-root passport, got %+v %v", p2, err)
	}
	offload := strings.Replace(xiaomi, "===END===", "===OFFLOAD===\nshortcut_fe\necm\n===IP_ADDRS===\nbr-lan 192.168.31.1\n===HAS_IP===\n1\n===END===", 1)
	p3, err := Parse("192.168.31.1", offload)
	if err != nil || len(p3.OffloadModules) != 2 || p3.LANInterface != "br-lan" || !p3.UseScopedPolicyTUN() {
		t.Fatalf("unexpected offload/lan passport: %+v %v", p3, err)
	}
}
