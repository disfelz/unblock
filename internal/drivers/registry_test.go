package drivers_test

import (
	"github.com/disfelz/unblock/internal/artifacts"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/disfelz/unblock/internal/drivers"
	"github.com/disfelz/unblock/internal/drivers/all"
	"github.com/disfelz/unblock/internal/drivers/miwifi"
	"github.com/disfelz/unblock/internal/drivers/openwrt"
	"github.com/disfelz/unblock/internal/probe"
)

func TestPlans(t *testing.T) {
	r := drivers.NewRegistry(miwifi.New(), openwrt.New())
	net := drivers.Network{Upstream: netip.MustParseAddr("198.51.100.4"), Pilot: netip.MustParseAddr("192.168.31.22"), Port: 7893}
	candidates := []struct {
		passport  probe.DevicePassport
		mechanism string
	}{
		{probe.DevicePassport{OSType: probe.OSMiWiFiStock, Model: "RA72", FirmwareVersion: "1.0.122", Firewall: probe.FirewallIptables, HasTProxy: true}, "iptables"},
		{probe.DevicePassport{OSType: probe.OSOpenWrt, Model: "board", FirmwareVersion: "25.12.0", Firewall: probe.FirewallNftables, HasTProxy: true}, "nftables"},
		{probe.DevicePassport{OSType: probe.OSOpenWrt, Model: "board", FirmwareVersion: "23.05.5", Firewall: probe.FirewallIptables, HasTProxy: true}, "iptables"},
		{probe.DevicePassport{OSType: probe.OSMiWiFiStock, Model: "RA72", FirmwareVersion: "1.0.122", Firewall: probe.FirewallIptables, HasTun: true}, "tun"},
	}
	for _, c := range candidates {
		t.Run(string(c.passport.OSType)+"/"+c.mechanism, func(t *testing.T) {
			d, err := r.Resolve(&c.passport)
			if err != nil {
				t.Fatal(err)
			}
			plan, err := d.Plan(&c.passport, net)
			if err != nil || plan.Mechanism != c.mechanism {
				t.Fatalf("invalid plan: %v", err)
			}
			if c.mechanism == "tun" {
				if plan.Files["start.sh"] == "" || plan.Files["stop.sh"] == "" {
					t.Fatal("TUN plan missing start/stop scripts")
				}
				return
			}
			up, down := plan.Files["rules-up.sh"], plan.Files["rules-down.sh"]
			for _, token := range []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32", "198.51.100.4", "192.168.31.22", "pilot-armed", "rules-owned", "exit 0", "11089", "table 100", "br-lan", "22", "80", "443"} {
				if !strings.Contains(up, token) {
					t.Errorf("rules-up omitted %q", token)
				}
			}
			if !strings.Contains(down, "rules-owned") || strings.Contains(down, "flush") {
				t.Fatal("rollback is not scoped")
			}
			if !strings.Contains(plan.Files["check.sh"], "check -c") {
				t.Fatal("missing pre-flight check")
			}
			if c.passport.OSType == probe.OSOpenWrt && !strings.Contains(plan.Files["init.d/unblock"], "USE_PROCD=1") {
				t.Fatal("missing procd service")
			}
			shell := os.Getenv("UNBLOCK_TEST_SH")
			if shell == "" {
				shell, _ = exec.LookPath("sh")
			}
			if shell != "" {
				for name, script := range plan.Files {
					cmd := exec.Command(shell, "-n")
					cmd.Stdin = strings.NewReader(script)
					if out, err := cmd.CombinedOutput(); err != nil {
						t.Errorf("%s: %v: %s", name, err, out)
					}
				}
			}
		})
	}
	if _, err := r.Resolve(nil); err == nil {
		t.Fatal("nil passport resolved")
	}
	if _, err := r.Resolve(&probe.DevicePassport{OSType: probe.OSMiWiFiStock, Model: "RA72", FirmwareVersion: "1.0.123"}); err != nil {
		t.Fatalf("universal miwifi driver should resolve any firmware: %v", err)
	}
	if _, err := r.Resolve(&probe.DevicePassport{OSType: probe.OSOpenWrt, Model: "board", FirmwareVersion: "SNAPSHOT"}); err != nil {
		t.Fatalf("universal openwrt driver should resolve SNAPSHOT: %v", err)
	}
}

func TestRulesIdempotentInShell(t *testing.T) {
	shell := os.Getenv("UNBLOCK_TEST_SH")
	if shell == "" {
		shell, _ = exec.LookPath("sh")
	}
	if shell == "" {
		t.Skip("POSIX shell unavailable")
	}
	n := drivers.Network{Upstream: netip.MustParseAddr("198.51.100.4"), Pilot: netip.MustParseAddr("192.168.31.22"), Port: 7893}
	for _, fw := range []probe.FirewallType{probe.FirewallIptables, probe.FirewallNftables} {
		t.Run(string(fw), func(t *testing.T) {
			dir := t.TempDir()
			plan, err := drivers.Render("test", filepath.ToSlash(dir), &probe.DevicePassport{Firewall: fw, HasTProxy: true}, n, true)
			if err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"rules-up.sh", "rules-down.sh"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(plan.Files[name]), 0755); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command(shell, "-s")
			cmd.Dir = dir
			cmd.Stdin = strings.NewReader(`set -eu
ip() {
    case "$*" in
        '-4 rule show')
            if [ -f policy-rule ]; then echo '11089:  from all fwmark 0x01000000/0x01000000 lookup 100'; fi ;;
        '-4 route show table all'|'-4 route show table 100')
            if [ -f policy-route ]; then printf '%s\n' "${route_line:-local 0.0.0.0/0 dev lo table 100 scope host}"; fi
            if [ -f foreign-policy ]; then echo 'default via 192.168.31.1 dev eth0 table 100'; fi ;;
        '-4 rule add '*) : > policy-rule; echo "policy $*" >> calls ;;
        '-4 route add '*) : > policy-route; echo "policy $*" >> calls ;;
        '-4 rule del '*) rm policy-rule ;;
        '-4 route del '*) rm policy-route ;;
        *) return 1 ;;
    esac
}
iptables() {
    case "$*" in
        '-t mangle -S UNBLOCK') [ -f chain ] ;;
        '-t mangle -S') if [ -f chain ]; then echo '-N UNBLOCK'; fi ;;
        '-t mangle -N UNBLOCK') [ ! -f chain ]; : > chain; echo created >> calls ;;
        '-t mangle -X UNBLOCK') rm chain ;;
        '-t mangle -C PREROUTING '*) [ -f jump ] ;;
        '-t mangle -I PREROUTING 1 '*) : > jump ;;
        '-t mangle -D PREROUTING '*) rm jump ;;
    esac
}
nft() {
    case "$*" in
        'list table inet unblock') [ -f chain ] ;;
        'list tables') if [ -f chain ]; then echo 'table inet unblock'; fi ;;
        'delete table inet unblock') rm chain ;;
        '-f -') cat >/dev/null; [ ! -f chain ]; : > chain; echo created >> calls ;;
    esac
}
if ( . ./rules-up.sh ); then exit 31; fi
: > pilot-armed
: > chain
if ( . ./rules-up.sh ); then exit 32; fi
test -f chain
rm chain
( . ./rules-up.sh )
( . ./rules-up.sh )
test "$(grep -c created calls)" = 1
test "$(grep -c 'rule add' calls)" = 1
( . ./rules-down.sh )
( . ./rules-down.sh )
test ! -e chain && test ! -e jump && test ! -e rules-owned
test ! -e policy-rule && test ! -e policy-route
route_line='local   default   dev lo scope host'
( . ./rules-up.sh )
: > foreign-policy
if ( . ./rules-down.sh ); then exit 33; fi
test -f foreign-policy && test -f rules-owned
test ! -e policy-rule && test ! -e policy-route
rm foreign-policy
( . ./rules-down.sh )
test ! -e rules-owned
`)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("fake shell: %v: %s", err, out)
			}
		})
	}
}

func TestDetachedWatchdog(t *testing.T) {
	shell := os.Getenv("UNBLOCK_TEST_SH")
	if shell == "" {
		shell, _ = exec.LookPath("sh")
	}
	if shell == "" {
		t.Skip("POSIX test shell unavailable")
	}
	local := t.TempDir()
	base := filepath.ToSlash(local)
	if runtime.GOOS == "windows" {
		base = "/" + strings.ToLower(base[:1]) + base[2:]
	}
	p := &probe.DevicePassport{OSType: probe.OSMiWiFiStock, Firewall: probe.FirewallIptables, HasTProxy: true}
	n := drivers.Network{Upstream: netip.MustParseAddr("198.51.100.4"), Pilot: netip.MustParseAddr("192.168.31.22"), Port: 7893}
	plan, err := drivers.PilotPlan("miwifi_stock", base, p, n, artifacts.PersistentRaw)
	if err != nil {
		t.Fatal(err)
	}
	timer := plan.Files["watchdog.sh"]
	if !strings.Contains(timer, "sleep 60") {
		t.Fatal("pilot deadline changed")
	}
	files := map[string]string{
		"watchdog.sh": strings.Replace(strings.Replace(timer, "detach() {", "command() { return 1; }\ndetach() {", 1), "sleep 60", "sleep 2", 1),
		"owner.json":  "fixture-owner",
		"rollback.sh": "#!/bin/sh\n[ \"$1\" = fixture-owner ] && printf 'rollback executed' > '" + base + "/finished'\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(local, name), []byte(body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(shell, "-s")
	cmd.Dir = local
	cmd.Stdin = strings.NewReader("exec ./watchdog.sh arm\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("watchdog arm: %v %s", err, out)
	}
	if _, err := os.Stat(filepath.Join(local, "pilot-armed")); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if data, err := os.ReadFile(filepath.Join(local, "finished")); err == nil && string(data) == "rollback executed" {
			return
		}
	}
	t.Fatal("detached watchdog did not call rollback")
}

func TestProbeReportsCurlCodesWithLegacyTimeout(t *testing.T) {
	shell := os.Getenv("UNBLOCK_TEST_SH")
	if shell == "" {
		shell, _ = exec.LookPath("sh")
	}
	if shell == "" {
		t.Skip("POSIX test shell unavailable")
	}
	p := &probe.DevicePassport{OSType: probe.OSMiWiFiStock, Model: "RA72", FirmwareVersion: "1.0.122", Firewall: probe.FirewallIptables, HasTProxy: true}
	n := drivers.Network{Upstream: netip.MustParseAddr("198.51.100.4"), Pilot: netip.MustParseAddr("192.168.31.22"), Port: 7893}
	plan, err := miwifi.New().Plan(p, n)
	if err != nil {
		t.Fatal(err)
	}
	stubs := `
sleep() { :; }
readlink() { printf /data/unblock/sing-box; }
nslookup() { return 0; }
timeout() {
    case "$*" in
        '-t 1 sh -c exit 0') return 0 ;;
        '-t 5 nslookup example.com 127.0.0.1') return 1 ;;
        *) return 2 ;;
    esac
}
curl() {
    case "$*" in
        *'dns-query'*) return 0 ;;
        *'--socks5-hostname'*) printf 000; return 97 ;;
        *'-x http://127.0.0.1:17893'*) printf 000; return 7 ;;
        *) printf 200; return 0 ;;
    esac
}
`
	cmd := exec.Command(shell, "-s")
	cmd.Stdin = strings.NewReader(stubs + plan.Files["verify.sh"])
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("diagnostic script failed: %v: %s", err, out)
	}
	for _, expected := range []string{"dns_ok=0", "dns_probe_code=1", "direct_https_ok=1", "direct_http_status=200", "tunnel_https_ok=0", "tunnel_http_proxy_code=7", "tunnel_curl_code=97", "tunnel_dns_ok=1"} {
		if !strings.Contains(string(out), expected) {
			t.Errorf("missing %s in %q", expected, out)
		}
	}
}

func TestPilotLogSanitizesBeforeStorage(t *testing.T) {
	shell := os.Getenv("UNBLOCK_TEST_SH")
	if shell == "" {
		shell, _ = exec.LookPath("sh")
	}
	if shell == "" {
		t.Skip("POSIX test shell unavailable")
	}
	p := &probe.DevicePassport{OSType: probe.OSMiWiFiStock, Firewall: probe.FirewallIptables, HasTProxy: true}
	n := drivers.Network{Upstream: netip.MustParseAddr("198.51.100.4"), Pilot: netip.MustParseAddr("192.168.31.22"), Port: 7893}
	plan, err := drivers.PilotPlan("miwifi_stock", "/data/unblock", p, n, artifacts.PersistentRaw)
	if err != nil {
		t.Fatal(err)
	}
	script := plan.Files["start.sh"]
	_, tail, ok := strings.Cut(script, "sanitize_log() {")
	if !ok {
		t.Fatal("missing log sanitizer")
	}
	body, _, ok := strings.Cut(tail, "\n}\n")
	if !ok {
		t.Fatal("missing log sanitizer end")
	}
	input := "sanitize_log() {" + body + "\n}\nsanitize_log <<'TEST_LOG'\n" + "tls handshake with 198.51.100.4 failed, credential secret\nauth rejected, token=hidden\nTEST_LOG\n"
	cmd := exec.Command(shell, "-s")
	cmd.Stdin = strings.NewReader(input)
	out, err := cmd.CombinedOutput()
	if err != nil || string(out) != "tls_handshake\nauthentication\n" {
		t.Fatalf("sanitizer output: %q, err=%v", out, err)
	}
}

func TestPilotLoggerDoesNotKeepLockDescriptor(t *testing.T) {
	shell := os.Getenv("UNBLOCK_TEST_SH")
	if shell == "" {
		shell, _ = exec.LookPath("bash")
	}
	if shell == "" {
		t.Skip("bash with /proc descriptors unavailable")
	}
	if out, _ := exec.Command(shell, "-c", `[ -n "${BASH_VERSION:-}" ] && [ -d "/proc/$BASHPID/fd" ] && echo ok`).Output(); strings.TrimSpace(string(out)) != "ok" {
		t.Skip("bash with /proc descriptors unavailable")
	}
	p := &probe.DevicePassport{OSType: probe.OSMiWiFiStock, Firewall: probe.FirewallIptables, HasTProxy: true}
	n := drivers.Network{Upstream: netip.MustParseAddr("198.51.100.4"), Pilot: netip.MustParseAddr("192.168.31.22"), Port: 7893}
	plan, err := drivers.PilotPlan("miwifi_stock", "/data/unblock", p, n, artifacts.PersistentRaw)
	if err != nil {
		t.Fatal(err)
	}
	_, after, ok := strings.Cut(plan.Files["start.sh"], ": > \"$BASE/log-owned\"\n")
	if !ok {
		t.Fatal("missing logger startup")
	}
	logger, _, ok := strings.Cut(after, ") &")
	if !ok {
		t.Fatal("logger is not started asynchronously")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "log-input"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(shell, "-s")
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(`set -eu
BASE=.
PILOT_LOG=./log-output
: > lock-fixture
exec 9< lock-fixture
sanitize_log() {
    ls -l "/proc/$BASHPID/fd" | grep -q lock-fixture && return 1
    printf 'closed'
}
` + logger + ") &\nwait $!\ncat log-output\n")
	out, err := cmd.CombinedOutput()
	if err != nil || string(out) != "closed" {
		t.Fatalf("logger inherited lock descriptor: %q, %v", out, err)
	}
}

func TestUniversalDriversAndPolicyTUNPlans(t *testing.T) {
	reg := all.DefaultRegistry()
	cases := []struct {
		name      string
		passport  probe.DevicePassport
		driver    string
		autostart string
		iface     string
		mechanism string
	}{
		{
			name:      "miwifi_ax6000_policy_tun",
			passport:  probe.DevicePassport{Host: "192.168.31.1", OSType: probe.OSMiWiFiStock, Model: "RA72", FirmwareVersion: "1.0.122", Firewall: probe.FirewallIptables, HasTProxy: true, HasTun: true, HasIP: true, HasUCI: true, LANInterface: "br-lan", OffloadModules: []string{"ecm", "shortcut_fe"}},
			driver:    "miwifi_stock",
			autostart: "miwifi_uci",
			iface:     "br-lan",
			mechanism: "tun_iptables",
		},
		{
			name:      "openwrt_snapshot_tproxy",
			passport:  probe.DevicePassport{Host: "192.168.1.1", OSType: probe.OSOpenWrt, Model: "xiaomi,mi-router-ax6000", FirmwareVersion: "SNAPSHOT", Firewall: probe.FirewallNftables, HasTProxy: true, HasIP: true, LANInterface: "br-lan"},
			driver:    "openwrt",
			autostart: "openwrt_procd",
			iface:     "br-lan",
			mechanism: "nftables",
		},
		{
			name:      "keenetic_entware_policy_tun",
			passport:  probe.DevicePassport{Host: "192.168.1.1", OSType: probe.OSKeeneticEntware, Model: "KN-1011", Firewall: probe.FirewallIptables, HasTun: true, HasIP: true, HasEntware: true, LANInterface: "br0", PersistentDir: "/opt/etc/unblock"},
			driver:    "keenetic_entware",
			autostart: "entware_init",
			iface:     "br0",
			mechanism: "tun_iptables",
		},
		{
			name:      "asuswrt_jffs",
			passport:  probe.DevicePassport{Host: "192.168.50.1", OSType: probe.OSAsuswrt, Model: "RT-AX86U", Firewall: probe.FirewallIptables, HasTProxy: true, HasIP: true, LANInterface: "br0", PersistentDir: "/jffs/unblock"},
			driver:    "asuswrt",
			autostart: "asuswrt_jffs",
			iface:     "br0",
			mechanism: "iptables",
		},
		{
			name:      "generic_linux_systemd",
			passport:  probe.DevicePassport{Host: "192.168.2.1", OSType: probe.OSGenericLinux, Model: "NanoPi-R4S", Firewall: probe.FirewallNftables, HasTProxy: true, HasIP: true, HasSystemd: true, LANInterface: "eth1", PersistentDir: "/opt/unblock"},
			driver:    "generic_linux",
			autostart: "generic_systemd",
			iface:     "eth1",
			mechanism: "nftables",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, err := reg.Resolve(&tc.passport)
			if err != nil {
				t.Fatalf("resolve failed: %v", err)
			}
			if d.Name() != tc.driver || d.AutostartMode(&tc.passport) != tc.autostart || !d.SupportsPermanent(&tc.passport) {
				t.Fatalf("unexpected driver metadata: name=%s autostart=%s perm=%v", d.Name(), d.AutostartMode(&tc.passport), d.SupportsPermanent(&tc.passport))
			}
			netCfg := drivers.Network{
				Upstream:     netip.MustParseAddr("198.51.100.4"),
				Port:         7893,
				LANInterface: tc.passport.LANInterface,
				WholeLAN:     true,
			}
			plan, err := d.PermanentPlan(&tc.passport, netCfg, artifacts.PersistentGzip)
			if err != nil {
				t.Fatalf("permanent plan failed: %v", err)
			}
			if !plan.Permanent || plan.Mechanism != tc.mechanism || plan.LANInterface != tc.iface {
				t.Fatalf("unexpected permanent plan: %+v", plan)
			}
			if tc.autostart == "miwifi_uci" {
				const reloadCron = "/etc/init.d/cron restart 2>/dev/null || killall -HUP crond 2>/dev/null || :"
				if !strings.Contains(plan.Files["enable-autostart.sh"], "mv -f \"$BASE/cron.tmp\" /etc/crontabs/root\n        "+reloadCron+"\n    fi") {
					t.Error("enable must reload cron only after replacing the crontab")
				}
				if !strings.Contains(plan.Files["uninstall.sh"], "mv -f /tmp/unblock-cron.tmp /etc/crontabs/root\n    "+reloadCron+"\nfi") {
					t.Error("uninstall must reload cron only after replacing the crontab")
				}
			}
			if tc.mechanism == "tun_iptables" {
				up := plan.Files["rules-up.sh"]
				for _, tok := range []string{"default dev unblock0 table 100", "FORWARD -i " + tc.iface + " -o unblock0", "REDIRECT --to-ports 7894", "rp_filter"} {
					if !strings.Contains(up, tok) {
						t.Errorf("tun_iptables rules-up missing %q", tok)
					}
				}
				if strings.Contains(up, "qca-nss-ecm stop") {
					t.Error("policy TUN must not stop qca-nss-ecm")
				}
			}
			shell := os.Getenv("UNBLOCK_TEST_SH")
			if shell == "" {
				shell, _ = exec.LookPath("sh")
			}
			if shell != "" {
				for name, body := range plan.Files {
					cmd := exec.Command(shell, "-n")
					cmd.Stdin = strings.NewReader(body)
					if out, err := cmd.CombinedOutput(); err != nil {
						t.Errorf("%s syntax error: %v: %s", name, err, out)
					}
				}
			}
		})
	}
}

func TestPermanentMemoryAndHealthScripts(t *testing.T) {
	for _, tc := range []struct {
		ram       int
		firewall  probe.FirewallType
		tun       bool
		env       string
		mechanism string
		health    string
	}{
		{255, probe.FirewallIptables, false, "GOMEMLIMIT=28MiB GOGC=20", "iptables", "iptables -w 2 -t mangle -S UNBLOCK"},
		{385, probe.FirewallIptables, true, "GOMEMLIMIT=48MiB GOGC=25", "tun_iptables", "REDIRECT --to-ports 7894"},
		{511, probe.FirewallNftables, true, "GOMEMLIMIT=48MiB GOGC=25", "tun_nftables", "nft list table inet unblock"},
		{512, probe.FirewallNftables, false, "GOMEMLIMIT=96MiB GOGC=50", "nftables", "nft list table inet unblock"},
	} {
		t.Run(tc.mechanism, func(t *testing.T) {
			p := &probe.DevicePassport{
				Host: "192.168.31.1", TotalRAMMB: tc.ram, Firewall: tc.firewall,
				HasTun: tc.tun, HasTProxy: true, HasIP: true,
			}
			if tc.tun {
				p.OffloadModules = []string{"ecm"}
			}
			n := drivers.Network{Upstream: netip.MustParseAddr("198.51.100.4"), Port: 7893}
			plan, err := drivers.RenderPermanent("openwrt", "/etc/unblock", "openwrt_procd", p, n, artifacts.PersistentGzip)
			if err != nil {
				t.Fatal(err)
			}
			if plan.Mechanism != tc.mechanism {
				t.Fatalf("mechanism = %s", plan.Mechanism)
			}
			start := plan.Files["start.sh"]
			pathEnv := "PATH=\"/usr/sbin:/sbin:/usr/bin:/bin:${PATH:-}\"\nexport PATH\n"
			for _, snippet := range []string{pathEnv, "export " + tc.env, "flock -n -x 9", "/tmp/unblock-start.lock", "rules_healthy()", tc.health, "exec 9>&-"} {
				if !strings.Contains(start, snippet) {
					t.Errorf("start.sh missing %q", snippet)
				}
			}
			if !strings.Contains(plan.Files["enable-autostart.sh"], "procd_set_param env "+tc.env) {
				t.Fatal("procd environment is missing")
			}
			up := plan.Files["rules-up.sh"]
			if !strings.Contains(up, pathEnv) {
				t.Fatal("rules-up.sh needs an explicit PATH")
			}
			if tc.mechanism == "tun_iptables" &&
				!strings.Contains(up, "[ -w /proc/sys/net/ipv4/conf/unblock0/rp_filter ]; then\n    { printf '0\\n' > /proc/sys/net/ipv4/conf/unblock0/rp_filter; } 2>/dev/null || :") {
				t.Fatal("rp_filter write must be guarded and non-fatal")
			}
			if !strings.HasSuffix(plan.Files["uninstall.sh"], "rm -rf \"$BASE\"\nrm -f /tmp/unblock-start.lock\n") {
				t.Fatal("uninstall must remove its lock last")
			}
			shell := os.Getenv("UNBLOCK_TEST_SH")
			if shell == "" {
				shell, _ = exec.LookPath("sh")
			}
			if shell == "" {
				t.Skip("POSIX shell unavailable")
			}
			for name, body := range plan.Files {
				cmd := exec.Command(shell, "-n")
				cmd.Stdin = strings.NewReader(body)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Errorf("%s syntax error: %v: %s", name, err, out)
				}
			}
		})
	}
}

func TestPermanentStartRecoveryInShell(t *testing.T) {
	shell := os.Getenv("UNBLOCK_TEST_SH")
	if shell == "" {
		shell, _ = exec.LookPath("sh")
	}
	if shell == "" {
		t.Skip("POSIX shell unavailable")
	}
	p := &probe.DevicePassport{TotalRAMMB: 385, Firewall: probe.FirewallIptables, HasTProxy: true, HasIP: true}
	n := drivers.Network{Upstream: netip.MustParseAddr("198.51.100.4"), Port: 7893}
	plan, err := drivers.RenderPermanent("miwifi", "/data/unblock", "miwifi_uci", p, n, artifacts.PersistentRaw)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		scenario, trace string
		code, ticks     int
	}{
		{"healthy", "", 0, 0},
		{"firewall-restarted", "down\nup\n", 0, 0},
		{"dead", "down\ncheck\nrun 48MiB 25\nup\n", 0, 1},
		{"slow-exec", "down\ncheck\nrun 48MiB 25\nup\n", 0, 3},
		{"contended", "", 0, 0},
		{"missing-manifest", "", 61, 0},
		{"cleanup-failed", "down\n", 62, 0},
		{"check-failed", "down\ncheck\n", 63, 0},
		{"early-exit", "down\ncheck\nrun 48MiB 25\n", 64, 0},
		{"wrong-exe", "down\ncheck\nrun 48MiB 25\n", 65, 10},
		{"rules-unknown", "down\nup\n", 66, 0},
		{"rules-iptables", "down\nup\n", 75, 0},
		{"rules-nftables", "down\nup\n", 76, 0},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			dir := t.TempDir()
			for name, data := range map[string]string{
				"permanent.json": "{}", "sing-box.pid": "12345\n",
				"rules-owned": "", "route-owned": "", "rule-owned": "", "chain-owned": "", "trace": "",
				"rules-down.sh": "#!/bin/sh\nprintf 'down\\n' >> \"$BASE/trace\"\n[ \"$SCENARIO\" != cleanup-failed ]\n",
				"rules-up.sh":   "#!/bin/sh\nfor marker in rules-owned route-owned rule-owned chain-owned; do [ ! -e \"$BASE/$marker\" ] || exit 1; done\nprintf 'up\\n' >> \"$BASE/trace\"\ncase \"$SCENARIO\" in rules-unknown) exit 1 ;; rules-iptables) exit 75 ;; rules-nftables) exit 76 ;; esac\n",
				"check.sh":      "#!/bin/sh\nprintf 'check\\n' >> \"$BASE/trace\"\n[ \"$SCENARIO\" != check-failed ]\n",
				"sing-box":      "#!/bin/sh\nif ( : >&9 ) 2>/dev/null; then exit 1; fi\nprintf 'run %s %s\\n' \"$GOMEMLIMIT\" \"$GOGC\" >> \"$BASE/trace\"\n",
			} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if tc.scenario == "missing-manifest" {
				if err := os.Remove(filepath.Join(dir, "permanent.json")); err != nil {
					t.Fatal(err)
				}
			}
			start := strings.NewReplacer(
				"BASE='/data/unblock'", "export BASE=\"$TEST_BASE\"",
				"RUN_BIN='/data/unblock/sing-box'", "RUN_BIN=\"$TEST_BASE/sing-box\"",
				"/tmp/unblock-start.lock", "$TEST_BASE/start.lock",
				"detach \"$RUN_BIN\"", "\"$RUN_BIN\"",
			).Replace(plan.Files["start.sh"])
			// Supply deterministic command results without touching interfaces or processes outside the fixture.
			mocks := `
flock() { [ "$SCENARIO" != contended ]; }
ticks=0
readlink() {
    case "$SCENARIO" in
        dead|slow-exec|check-failed|early-exit|wrong-exe)
            [ "$1" != /proc/12345/exe ] || return 1
            [ "$ticks" -gt 0 ] || return 1
            [ "$SCENARIO" != slow-exec ] || [ "$ticks" -ge 3 ] || return 1
            [ "$SCENARIO" != wrong-exe ] || return 1
            ;;
    esac
    printf '%s\n' "$RUN_BIN"
}
ip() {
    case "$*" in
        '-4 rule show') printf '%s\n' '11089: from all fwmark 0x1000000/0x1000000 lookup 100' ;;
        '-4 route show table 100') printf '%s\n' 'local default dev lo scope host' ;;
        *) return 1 ;;
    esac
}
iptables() { [ "$SCENARIO" = healthy ]; }
kill() {
    if [ "$SCENARIO" = early-exit ]; then
        wait "$child" || :
        return 1
    fi
    return 0
}
sleep() {
    [ "$ticks" -gt 0 ] || wait "$child"
    ticks=$((ticks + 1))
    printf '1\n' >> "$BASE/ticks"
}
`
			cmd := exec.Command(shell)
			cmd.Env = append(os.Environ(), "TEST_BASE="+filepath.ToSlash(dir), "SCENARIO="+tc.scenario)
			cmd.Stdin = strings.NewReader(mocks + start)
			out, err := cmd.CombinedOutput()
			code := 0
			if err != nil {
				failure, ok := err.(*exec.ExitError)
				if !ok {
					t.Fatalf("start: %v: %s", err, out)
				}
				code = failure.ExitCode()
			}
			if code != tc.code {
				t.Fatalf("start: code %d, want %d: %s", code, tc.code, out)
			}
			got, err := os.ReadFile(filepath.Join(dir, "trace"))
			if err != nil || string(got) != tc.trace {
				t.Fatalf("trace = %q, want %q (err=%v, output=%s)", got, tc.trace, err, out)
			}
			if tc.scenario == "cleanup-failed" {
				if _, err := os.Stat(filepath.Join(dir, "rules-owned")); err != nil {
					t.Fatal("ownership was lost after failed cleanup:", err)
				}
			}
			ticks, err := os.ReadFile(filepath.Join(dir, "ticks"))
			if err != nil && !os.IsNotExist(err) || strings.Count(string(ticks), "\n") != tc.ticks {
				t.Fatalf("wait ticks = %q, want %d one-second waits: %v", ticks, tc.ticks, err)
			}
		})
	}
}

func TestPermanentRulesUpExitCodesInShell(t *testing.T) {
	shell := os.Getenv("UNBLOCK_TEST_SH")
	if shell == "" {
		shell, _ = exec.LookPath("sh")
	}
	if shell == "" {
		t.Skip("POSIX shell unavailable")
	}
	for _, tc := range []struct {
		scenario string
		firewall probe.FirewallType
		code     int
	}{
		{"rp-filter-write-fails", probe.FirewallIptables, 0},
		{"policy-conflict", probe.FirewallIptables, 71},
		{"table-conflict", probe.FirewallIptables, 71},
		{"chain-exists", probe.FirewallIptables, 72},
		{"missing-tun", probe.FirewallIptables, 73},
		{"route-failed", probe.FirewallIptables, 74},
		{"rule-failed", probe.FirewallIptables, 74},
		{"iptables-failed", probe.FirewallIptables, 75},
		{"nftables-failed", probe.FirewallNftables, 76},
	} {
		t.Run(tc.scenario, func(t *testing.T) {
			dir := t.TempDir()
			p := &probe.DevicePassport{
				Host: "192.168.31.1", OSType: probe.OSMiWiFiStock,
				Firewall: tc.firewall, HasTun: true, HasTProxy: true, HasIP: true,
			}
			n := drivers.Network{Upstream: netip.MustParseAddr("198.51.100.4"), Port: 7893}
			plan, err := drivers.RenderPermanent("miwifi", filepath.ToSlash(dir), "miwifi_uci", p, n, artifacts.PersistentRaw)
			if err != nil {
				t.Fatal(err)
			}
			for name, data := range map[string]string{"permanent.json": "{}", "rules-down.sh": "#!/bin/sh\nexit 1\n"} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if tc.scenario != "missing-tun" {
				if err := os.Mkdir(filepath.Join(dir, "tun"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			// A directory passes -w on the fixture but cannot be opened for writing.
			if err := os.Mkdir(filepath.Join(dir, "rp_filter"), 0700); err != nil {
				t.Fatal(err)
			}
			start := strings.NewReplacer(
				"/sys/class/net/unblock0", "\"$BASE/tun\"",
				"/proc/sys/net/ipv4/conf/unblock0/rp_filter", "\"$BASE/rp_filter\"",
			).Replace(plan.Files["rules-up.sh"])
			mocks := `
ip() {
    case "$*" in
        '-4 rule show') if [ "$SCENARIO" = policy-conflict ]; then echo '11089: from all lookup 100'; fi ;;
        '-4 route show table all') if [ "$SCENARIO" = table-conflict ]; then echo 'default dev tun9 table 100'; fi ;;
        '-4 route add '*) [ "$SCENARIO" != route-failed ] ;;
        '-4 rule add '*) [ "$SCENARIO" != rule-failed ] ;;
        *) return 1 ;;
    esac
}
iptables() {
    case "$*" in
        '-w 2 -t mangle -S UNBLOCK') [ "$SCENARIO" = chain-exists ] ;;
        '-w 2 -t nat -I PREROUTING '*REDIRECT*) [ "$SCENARIO" != iptables-failed ] ;;
        *) return 0 ;;
    esac
}
nft() {
    case "$*" in
        '-f -') cat >/dev/null ;;
    esac
    return 1
}
sleep() { printf 'tick\n'; }
`
			cmd := exec.Command(shell)
			cmd.Env = append(os.Environ(), "SCENARIO="+tc.scenario)
			cmd.Stdin = strings.NewReader(mocks + start)
			out, err := cmd.CombinedOutput()
			code := 0
			if err != nil {
				failure, ok := err.(*exec.ExitError)
				if !ok {
					t.Fatalf("rules-up.sh: %v: %s", err, out)
				}
				code = failure.ExitCode()
			}
			if code != tc.code {
				t.Fatalf("rules-up.sh code = %d, want %d: %s", code, tc.code, out)
			}
			if tc.scenario == "rp-filter-write-fails" && len(out) != 0 {
				t.Fatalf("rp_filter error leaked output: %s", out)
			}
			if tc.scenario == "missing-tun" && strings.Count(string(out), "tick\n") != 10 {
				t.Fatalf("TUN wait did not run for 10 steps: %q", out)
			}
		})
	}
}
