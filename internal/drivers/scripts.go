package drivers

import (
	"errors"
	"fmt"
	"net/netip"
	"path"
	"strings"

	"github.com/disfelz/unblock/internal/artifacts"
	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
)

const DNSPort = 7894

const routerScriptHeader = "#!/bin/sh\nset -eu\numask 077\nPATH=\"/usr/sbin:/sbin:/usr/bin:/bin:${PATH:-}\"\nexport PATH\n"

var excluded = []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4", "255.255.255.255/32"}
var excludedTun = []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/3"}

func Render(driver, base string, p *probe.DevicePassport, n Network, procd bool) (Plan, error) {
	n.UseIpset = false
	return render(driver, base, p, n, procd)
}

func render(driver, base string, p *probe.DevicePassport, n Network, procd bool) (Plan, error) {
	if n.LANInterface == "" && p != nil && p.LANInterface != "" {
		n.LANInterface = p.LANInterface
	}
	if !n.RouterIP.IsValid() && p != nil && p.Host != "" {
		if ip, err := netip.ParseAddr(p.Host); err == nil && ip.Is4() && ip.IsPrivate() {
			n.RouterIP = ip
		}
	}
	if err := n.Validate(); err != nil {
		return Plan{}, err
	}
	plan := Plan{
		Driver:       driver,
		Directory:    base,
		LANInterface: n.Iface(),
		Files:        map[string]string{},
	}

	prefix := routerScriptHeader + "BASE=" + transport.ShellQuote(base) + "\n"

	// 1. Policy-Routed TUN (MARK + ip rule + default dev unblock0 + nat bypass + filter FORWARD + nat DNS REDIRECT)
	// Proven on Xiaomi AX6000 (MiWiFi 4.4.60 + pppoe-wan + Qualcomm ECM/SFE) without stopping ECM.
	if p.UseScopedPolicyTUN() {
		var activate, deactivate string
		switch p.Firewall {
		case probe.FirewallIptables:
			plan.Mechanism = "tun_iptables"
			activate, deactivate = iptablesTun(n)
		case probe.FirewallNftables:
			plan.Mechanism = "tun_nftables"
			activate, deactivate = nftablesTun(n)
		default:
			return Plan{}, errors.New("тип firewall не определён")
		}
		plan.Files["rules-up.sh"] = prefix + policyUp + activate
		plan.Files["rules-down.sh"] = prefix + "[ -f \"$BASE/rules-owned\" ] || exit 0\n" + deactivate + policyDownTun
		plan.Files["verify.sh"] = prefix + verifyScript
		plan.Files["watchdog.sh"] = prefix + watchdogScript
		stop := `"$BASE/stop.sh"`
		if procd {
			stop = "/etc/init.d/unblock stop"
		}
		plan.Files["rollback.sh"] = prefix + "[ -f \"$BASE/pilot-armed\" ] || exit 0\n" + stop + "\nrm -f \"$BASE/pilot-armed\"\n"
		plan.Files["check.sh"] = prefix + "exec \"$BASE/sing-box\" check -c \"$BASE/config.json\" >/dev/null 2>&1\n"
		addServiceScripts(&plan, base, prefix, procd)
		return plan, nil
	}

	// 2. Standalone TUN fallback (auto_route) when no firewall is available
	if !p.HasTProxy {
		if !p.HasTun {
			return Plan{}, errors.New("TPROXY и TUN недоступны")
		}
		plan.Mechanism = "tun"
		plan.Files["rules-up.sh"] = prefix + ": > \"$BASE/rules-owned\"\n"
		plan.Files["rules-down.sh"] = prefix + "rm -f \"$BASE/rules-owned\"\n"
		plan.Files["verify.sh"] = prefix + verifyScript
		plan.Files["watchdog.sh"] = prefix + watchdogScript
		plan.Files["check.sh"] = prefix + "exec \"$BASE/sing-box\" check -c \"$BASE/config.json\" >/dev/null 2>&1\n"
		plan.Files["start.sh"] = prefix + tunStartScript
		plan.Files["stop.sh"] = prefix + tunStopScript
		plan.Files["rollback.sh"] = prefix + "[ -f \"$BASE/pilot-armed\" ] || exit 0\n\"$BASE/stop.sh\"\nrm -f \"$BASE/pilot-armed\"\n"
		return plan, nil
	}

	// 3. TPROXY mode (OpenWrt / Linux without ECM/SFE offloading)
	var activate, deactivate string
	switch p.Firewall {
	case probe.FirewallIptables:
		plan.Mechanism = "iptables"
		activate, deactivate = iptables(n)
	case probe.FirewallNftables:
		if !procd && p.OSType == probe.OSMiWiFiStock {
			return Plan{}, errors.New("для MiWiFi требуется iptables")
		}
		plan.Mechanism = "nftables"
		activate, deactivate = nftables(n)
	default:
		return Plan{}, errors.New("тип firewall не определён")
	}

	plan.Files["rules-up.sh"] = prefix + policyUp + activate
	plan.Files["rules-down.sh"] = prefix + "[ -f \"$BASE/rules-owned\" ] || exit 0\n" + deactivate + policyDown
	plan.Files["verify.sh"] = prefix + verifyScript
	plan.Files["watchdog.sh"] = prefix + watchdogScript
	stop := `"$BASE/stop.sh"`
	if procd {
		stop = "/etc/init.d/unblock stop"
	}
	plan.Files["rollback.sh"] = prefix + "[ -f \"$BASE/pilot-armed\" ] || exit 0\n" + stop + "\nrm -f \"$BASE/pilot-armed\"\n"
	plan.Files["check.sh"] = prefix + "exec \"$BASE/sing-box\" check -c \"$BASE/config.json\" >/dev/null 2>&1\n"
	addServiceScripts(&plan, base, prefix, procd)
	return plan, nil
}

func addServiceScripts(plan *Plan, base, prefix string, procd bool) {
	if procd {
		plan.Files["init.d/unblock"] = fmt.Sprintf(`#!/bin/sh /etc/rc.common
START=95
STOP=10
USE_PROCD=1
BASE=%s
start_service() {
    [ -s "$BASE/pilot-armed" ] || [ -f "$BASE/permanent.json" ] || return 1
    "$BASE/check.sh" || return 1
    procd_open_instance
    procd_set_param command "$BASE/sing-box" run -c "$BASE/config.json"
    procd_set_param respawn
    procd_close_instance
}
service_started() {
    "$BASE/check.sh" || return 1
    sleep 2
    service_running || return 1
    "$BASE/rules-up.sh"
}
stop_service() {
    "$BASE/rules-down.sh"
}
`, transport.ShellQuote(base))
	} else {
		plan.Files["start.sh"] = prefix + `[ -s "$BASE/pilot-armed" ] || [ -f "$BASE/permanent.json" ] || exit 1
"$BASE/check.sh"
if [ -s "$BASE/sing-box.pid" ]; then
    read -r pid < "$BASE/sing-box.pid"
    case "$pid" in ''|*[!0-9]*) exit 1 ;; esac
    if [ "$(readlink "/proc/$pid/exe" 2>/dev/null || :)" = "$BASE/sing-box" ]; then
        "$BASE/rules-up.sh"
        exit 0
    fi
fi
"$BASE/sing-box" run -c "$BASE/config.json" </dev/null >/dev/null 2>&1 &
echo "$!" > "$BASE/sing-box.pid"
sleep 3
kill -0 "$!"
"$BASE/rules-up.sh"
`
		plan.Files["stop.sh"] = prefix + `"$BASE/rules-down.sh"
if [ -s "$BASE/sing-box.pid" ]; then
    read -r pid < "$BASE/sing-box.pid"
    case "$pid" in ''|*[!0-9]*) exit 1 ;; esac
    if [ "$(readlink "/proc/$pid/exe" 2>/dev/null || :)" = "$BASE/sing-box" ]; then
        kill "$pid" 2>/dev/null || :
    fi
    rm -f "$BASE/sing-box.pid"
fi
`
	}
}

// RenderPermanent produces whole-LAN persistent scripts, autostart installer,
// and clean uninstall script for any supported router firmware.
func RenderPermanent(driver, base, autostartMode string, p *probe.DevicePassport, n Network, strategy artifacts.StorageStrategy) (Plan, error) {
	if strategy == artifacts.TmpPilot {
		return Plan{}, errors.New("постоянная установка невозможна в /tmp — требуется место в постоянном разделе")
	}
	n.WholeLAN = true
	if n.LANInterface == "" && p != nil && p.LANInterface != "" {
		n.LANInterface = p.LANInterface
	}
	if !n.RouterIP.IsValid() && p != nil && p.Host != "" {
		if ip, err := netip.ParseAddr(p.Host); err == nil && ip.Is4() && ip.IsPrivate() {
			n.RouterIP = ip
		}
	}
	plan, err := render(driver, base, p, n, autostartMode == "openwrt_procd")
	if err != nil {
		return Plan{}, err
	}
	if n.UseIpset {
		if plan.Mechanism != "tun_iptables" {
			return Plan{}, errors.New("выборочный ipset требует Policy-TUN с iptables")
		}
		if err := ipsetFiles(&plan, p, n); err != nil {
			return Plan{}, err
		}
	}
	plan.PilotOnly = false
	plan.Permanent = true
	plan.AutostartMode = autostartMode
	plan.StorageStrategy = strategy
	plan.BinaryPath = path.Join(base, "sing-box")
	plan.RuntimeBinaryPath = plan.BinaryPath
	if strategy == artifacts.PersistentGzip {
		plan.BinaryPath += ".gz"
		plan.RuntimeBinaryPath = RuntimeDir + "/sing-box"
	}

	header := routerScriptHeader + "BASE=" + transport.ShellQuote(base) + "\nRUN_BIN=" + transport.ShellQuote(plan.RuntimeBinaryPath) + "\n"
	memLimit, gc := permanentMemorySettings(p.TotalRAMMB)
	gcEnv := fmt.Sprintf("GOMEMLIMIT=%s GOGC=%d", memLimit, gc)

	unpackSnippet := `
ensure_binary() {
    if [ "$RUN_BIN" != "$BASE/sing-box" ] && [ ! -x "$RUN_BIN" ]; then
        RUNTIME=${RUN_BIN%/*}
        mkdir -p "$RUNTIME"
        chmod 0700 "$RUNTIME"
        trap 'rm -f "$RUN_BIN.tmp"' EXIT
        if command -v gzip >/dev/null 2>&1; then
            gzip -dc "$BASE/sing-box.gz" > "$RUN_BIN.tmp"
        else
            gunzip -c "$BASE/sing-box.gz" > "$RUN_BIN.tmp"
        fi
        chmod 0700 "$RUN_BIN.tmp"
        mv "$RUN_BIN.tmp" "$RUN_BIN"
        trap - EXIT
    fi
}
`
	plan.Files["check.sh"] = header + "export " + gcEnv + "\n" + unpackSnippet + "ensure_binary\nexec \"$RUN_BIN\" check -c \"$BASE/config.json\" >/dev/null 2>&1\n"

	if plan.Mechanism == "iptables" || plan.Mechanism == "tun_iptables" {
		plan.Files["rules-up.sh"] = strings.ReplaceAll(plan.Files["rules-up.sh"], "iptables -t", "iptables -w 2 -t")
		plan.Files["rules-down.sh"] = strings.ReplaceAll(plan.Files["rules-down.sh"], "iptables -t", "iptables -w 2 -t")
	}
	plan.Files["rules-up.sh"] = strings.ReplaceAll(plan.Files["rules-up.sh"], `[ -f "$BASE/pilot-armed" ] || exit 1`, `[ -f "$BASE/permanent.json" ] || exit 61`)

	plan.Files["start.sh"] = header + "export " + gcEnv + "\n"
	if autostartMode == "openwrt_procd" {
		plan.Files["start.sh"] += `
if [ "${1:-}" = --supervise ]; then
    while [ -f "$BASE/permanent.json" ]; do
        "$BASE/start.sh" || :
        sleep 15
    done
    exit 0
fi
`
	}
	plan.Files["start.sh"] += permanentRulesHealth(plan.Mechanism, n) + detachService + `
reset_rules() {
    # Keep ownership markers on failure so a later retry can finish cleanup.
    "$BASE/rules-down.sh" || return "$?"
    rm -f "$BASE/rules-owned" "$BASE/route-owned" "$BASE/rule-owned" "$BASE/chain-owned" "$BASE/dnsmasq-owned" "$BASE/ipset-owned"
}

apply_rules() {
    "$BASE/rules-up.sh" && return 0
    rc=$?
    case "$rc" in 7[1-8]) return "$rc" ;; *) return 66 ;; esac
}

start_locked() {
    command -v flock >/dev/null 2>&1 || return 62
    flock -n -x 9 || {
        [ "$?" -eq 1 ] && return 0
        return 62
    }
    [ -f "$BASE/permanent.json" ] || return 61
    if [ -s "$BASE/sing-box.pid" ]; then
        pid=
        read -r pid < "$BASE/sing-box.pid" || :
        case "$pid" in ''|*[!0-9]*) ;;
            *)
                if [ "$pid" -gt 1 ] && [ "$(readlink "/proc/$pid/exe" 2>/dev/null || :)" = "$RUN_BIN" ]; then
                    if rules_healthy; then return 0; fi
                    reset_rules || return 62
                    apply_rules
                    return "$?"
                fi
                ;;
        esac
    fi
    reset_rules || return 62
    rm -f "$BASE/sing-box.pid" || return 62
    "$BASE/check.sh" || return 63
    (
        exec 9>&-
        detach "$RUN_BIN" run -c "$BASE/config.json" </dev/null >/dev/null 2>&1
    ) &
    child=$!
    if ! printf '%s\n' "$child" > "$BASE/sing-box.pid"; then
        kill "$child" 2>/dev/null || :
        return 62
    fi
    attempt=0
    while :; do
        kill -0 "$child" 2>/dev/null || return 64
        if [ "$(readlink "/proc/$child/exe" 2>/dev/null || :)" = "$RUN_BIN" ]; then
            break
        fi
        [ "$attempt" -lt 10 ] || return 65
        sleep 1 || return 65
        attempt=$((attempt + 1))
    done
    apply_rules
}

[ -f "$BASE/permanent.json" ] || exit 61
[ ! -L /tmp/unblock-start.lock ] || exit 62
start_locked 9>>/tmp/unblock-start.lock && exit 0
rc=$?
case "$rc" in 6[1-6]|7[1-8]) exit "$rc" ;; *) exit 62 ;; esac
`

	plan.Files["stop.sh"] = header + permanentLock + transport.WaitForPilotLock
	if n.UseIpset && autostartMode == "miwifi_uci" {
		plan.Files["stop.sh"] += `
restart_ecm=0
if [ -f "$BASE/ipset-owned" ]; then restart_ecm=1; fi
`
	}
	plan.Files["stop.sh"] += `
if [ -f "$BASE/rules-owned" ]; then
    "$BASE/rules-down.sh"
fi
if [ -s "$BASE/sing-box.pid" ]; then
    read -r pid < "$BASE/sing-box.pid"
    case "$pid" in ''|*[!0-9]*) ;;
        *)
            if [ "$pid" -gt 1 ] && [ "$(readlink "/proc/$pid/exe" 2>/dev/null || :)" = "$RUN_BIN" ]; then
                kill "$pid" 2>/dev/null || :
                for attempt in 1 2 3; do
                    [ "$(readlink "/proc/$pid/exe" 2>/dev/null || :)" = "$RUN_BIN" ] || break
                    sleep 1
                done
                if [ "$(readlink "/proc/$pid/exe" 2>/dev/null || :)" = "$RUN_BIN" ]; then
                    kill -KILL "$pid" 2>/dev/null || :
                    sleep 1
                    [ "$(readlink "/proc/$pid/exe" 2>/dev/null || :)" != "$RUN_BIN" ]
                fi
            fi
            ;;
    esac
    rm -f "$BASE/sing-box.pid"
fi
if [ "${1:-}" = --uninstall ]; then
    rm -f "$BASE/permanent.json"
fi
`
	if n.UseIpset && autostartMode == "miwifi_uci" {
		plan.Files["stop.sh"] += `
if [ "$restart_ecm" = 1 ] && [ -x /etc/init.d/qca-nss-ecm ]; then
    /etc/init.d/qca-nss-ecm restart 2>/dev/null || :
fi
`
	}
	plan.Files["verify.sh"] = header + "DNS_BIND=" + transport.ShellQuote(p.DNSListenAddr) + "\nROUTER_ADDR=" + transport.ShellQuote(p.Host) + "\n" + strings.ReplaceAll(verifyScript, "$BASE/sing-box", "$RUN_BIN")

	enableScript, disableScript := autostartScripts(autostartMode, base, gcEnv)
	plan.Files["enable-autostart.sh"] = header + enableScript
	plan.Files["uninstall.sh"] = header + disableScript + `
if [ -x "$BASE/stop.sh" ]; then
    "$BASE/stop.sh" --uninstall
fi
if [ "$RUN_BIN" != "$BASE/sing-box" ]; then
    rm -f "$RUN_BIN" "$RUN_BIN.tmp"
    rmdir "${RUN_BIN%/*}" 2>/dev/null || :
fi
` + RemoveInstallationFiles + "rm -f /tmp/unblock-start.lock\n"
	return plan, nil
}

const permanentLock = `
[ ! -L /tmp/unblock-start.lock ] || exit 1
exec 9>>/tmp/unblock-start.lock
`

func permanentMemorySettings(ram int) (string, int) {
	switch {
	case ram < 256:
		return "28MiB", 20
	case ram < 512:
		return "48MiB", 25
	default:
		return "96MiB", 50
	}
}

func permanentRulesHealth(mechanism string, n Network) string {
	var body strings.Builder
	body.WriteString("rules_healthy() {\n    [ -f \"$BASE/rules-owned\" ] || return 1\n")
	if mechanism == "tun" {
		body.WriteString("    [ -e /sys/class/net/" + probe.TunInterface + " ]\n}\n")
		return body.String()
	}

	body.WriteString("    [ -f \"$BASE/rule-owned\" ] && [ -f \"$BASE/route-owned\" ] && [ -f \"$BASE/chain-owned\" ] || return 1\n")
	route := table100LocalRoute
	if mechanism == "tun_iptables" || mechanism == "tun_nftables" {
		route = table100TunRoute
		body.WriteString("    [ -e /sys/class/net/" + probe.TunInterface + " ] || return 1\n")
	}
	fmt.Fprintf(&body, "    rules=$(ip -4 rule show) || return 1\n    printf '%%s\\n' \"$rules\" | grep -Eq '%s' || return 1\n", probe.PilotRuleSelector)
	fmt.Fprintf(&body, "    routes=$(read_table100) || return 1\n    [ \"$(printf '%%s\\n' \"$routes\" | wc -l)\" -eq 1 ] || return 1\n    printf '%%s\\n' \"$routes\" | grep -Eq '%s' || return 1\n", route)
	switch mechanism {
	case "iptables", "tun_iptables":
		body.WriteString("    iptables -w 2 -t mangle -S UNBLOCK >/dev/null || return 1\n")
		fmt.Fprintf(&body, "    iptables -w 2 -t mangle -C PREROUTING -i %s -m comment --comment unblock-lan-v1 -j UNBLOCK || return 1\n", n.Iface())
		if n.UseIpset {
			body.WriteString(`    ipset list -n unblock >/dev/null 2>&1 || return 1
    [ -f "$BASE/dnsmasq-owned" ] && [ ! -L "$DNS_FILE" ] && cmp -s "$DNS_SOURCE" "$DNS_FILE" || return 1
    iptables -w 2 -t filter -C INPUT -i unblock0 -m comment --comment unblock-lan-v1 -j ACCEPT || return 1
`)
			for _, proto := range []string{"tcp", "udp"} {
				fmt.Fprintf(&body, "    iptables -w 2 -t mangle -C UNBLOCK %s || return 1\n", tunMarkArgs(proto, true))
			}
		} else if mechanism == "tun_iptables" && n.RouterIP.Is4() {
			for _, proto := range []string{"tcp", "udp"} {
				fmt.Fprintf(&body, "    iptables -w 2 -t nat -C PREROUTING -i %s -d %s/32 -p %s --dport 53 -m comment --comment unblock-lan-v1 -j REDIRECT --to-ports %d || return 1\n", n.Iface(), n.RouterIP, proto, DNSPort)
			}
		}
	case "nftables", "tun_nftables":
		body.WriteString("    table=$(nft list table inet unblock) || return 1\n    printf '%s\\n' \"$table\" | grep -Fq 'jump pilot' || return 1\n")
		if mechanism == "tun_nftables" && n.RouterIP.Is4() {
			fmt.Fprintf(&body, "    printf '%%s\\n' \"$table\" | grep -Fq 'redirect to :%d' || return 1\n", DNSPort)
		}
	}
	body.WriteString("    return 0\n}\n")
	if n.UseIpset {
		return ipsetDNSPaths(n.DnsmasqConfDir) + table100Routes + body.String()
	}
	return table100Routes + body.String()
}

func autostartScripts(mode, base, gcEnv string) (enable, disable string) {
	switch mode {
	case "miwifi_uci":
		// MiWiFi persists both /etc/config/firewall (UCI) and /etc/crontabs/root (/data/etc/crontabs/root).
		enable = `
if uci -q get firewall.unblock_autostart >/dev/null 2>&1; then
    [ "$(uci -q get firewall.unblock_autostart.path)" = "$BASE/start.sh" ] || exit 81
fi
uci set firewall.unblock_autostart=include
uci set firewall.unblock_autostart.type=script
uci set firewall.unblock_autostart.path="$BASE/start.sh"
uci set firewall.unblock_autostart.enabled=1
uci commit firewall
if [ -f /etc/crontabs/root ]; then
    entry="* * * * * /bin/sh $BASE/start.sh >/dev/null 2>&1 # unblock-autostart"
    if ! grep -Fq '# unblock-autostart' /etc/crontabs/root; then
        cp -p /etc/crontabs/root "$BASE/cron.tmp"
        printf '\n%s\n' "$entry" >> "$BASE/cron.tmp"
        mv -f "$BASE/cron.tmp" /etc/crontabs/root
        /etc/init.d/cron restart 2>/dev/null || killall -HUP crond 2>/dev/null || :
    fi
fi
`
		disable = `
if command -v uci >/dev/null 2>&1 && [ "$(uci -q get firewall.unblock_autostart.path)" = "$BASE/start.sh" ]; then
    uci delete firewall.unblock_autostart 2>/dev/null || :
    uci commit firewall 2>/dev/null || :
fi
entry="* * * * * /bin/sh $BASE/start.sh >/dev/null 2>&1 # unblock-autostart"
if [ -f /etc/crontabs/root ] && grep -Fxq "$entry" /etc/crontabs/root; then
    [ ! -L /etc/crontabs/root ] && [ ! -L "$BASE/cron.tmp" ] || exit 81
    cp -p /etc/crontabs/root "$BASE/cron.tmp"
    grep -Fxv "$entry" /etc/crontabs/root > "$BASE/cron.tmp" || [ "$?" = 1 ] || exit 81
    mv -f "$BASE/cron.tmp" /etc/crontabs/root
    /etc/init.d/cron restart 2>/dev/null || killall -HUP crond 2>/dev/null || :
fi
`
	case "openwrt_procd":
		enable = fmt.Sprintf(`
[ ! -e /etc/init.d/unblock ] && [ ! -L /etc/init.d/unblock ] || exit 81
cat > /etc/init.d/unblock <<'UNBLOCK_PROCD'
#!/bin/sh /etc/rc.common
START=95
STOP=10
USE_PROCD=1
BASE=%s
start_service() {
    [ -f "$BASE/permanent.json" ] || return 1
    procd_open_instance
    procd_set_param command "$BASE/start.sh" --supervise
    procd_set_param env %s
    procd_set_param respawn 3600 5 0
    procd_close_instance
}
service_stopped() {
    "$BASE/stop.sh"
}
UNBLOCK_PROCD
chmod 0755 /etc/init.d/unblock
/etc/init.d/unblock enable
`, transport.ShellQuote(base), gcEnv)
		disable = `
if [ -x /etc/init.d/unblock ] && [ ! -L /etc/init.d/unblock ] && grep -Fxq "BASE='$BASE'" /etc/init.d/unblock; then
    /etc/init.d/unblock stop 2>/dev/null || :
    /etc/init.d/unblock disable 2>/dev/null || :
    rm -f /etc/init.d/unblock
fi
`
	case "entware_init":
		enable = fmt.Sprintf(`
[ ! -e /opt/etc/init.d/S99unblock ] && [ ! -L /opt/etc/init.d/S99unblock ] || exit 81
cat > /opt/etc/init.d/S99unblock <<'UNBLOCK_ENTWARE'
#!/bin/sh
BASE=%s
case "${1:-}" in
    start) "$BASE/start.sh" ;;
    stop) "$BASE/stop.sh" ;;
    restart) "$BASE/stop.sh"; "$BASE/start.sh" ;;
    *) echo "Usage: $0 {start|stop|restart}"; exit 1 ;;
esac
UNBLOCK_ENTWARE
chmod 0755 /opt/etc/init.d/S99unblock
`, transport.ShellQuote(base))
		disable = `
if [ -x /opt/etc/init.d/S99unblock ] && [ ! -L /opt/etc/init.d/S99unblock ] && grep -Fxq "BASE='$BASE'" /opt/etc/init.d/S99unblock; then
    /opt/etc/init.d/S99unblock stop 2>/dev/null || :
    rm -f /opt/etc/init.d/S99unblock
fi
`
	case "asuswrt_jffs":
		enable = `
mkdir -p /jffs/scripts
[ -f /jffs/scripts/services-start ] || printf '#!/bin/sh\n' > /jffs/scripts/services-start
if ! grep -Fq "$BASE/start.sh" /jffs/scripts/services-start; then
    printf '%s/start.sh # unblock-autostart\n' "$BASE" >> /jffs/scripts/services-start
fi
chmod 0755 /jffs/scripts/services-start
`
		disable = `
if [ -f /jffs/scripts/services-start ]; then
    grep -Fxv "$BASE/start.sh # unblock-autostart" /jffs/scripts/services-start > /jffs/scripts/services-start.tmp || :
    mv /jffs/scripts/services-start.tmp /jffs/scripts/services-start
    chmod 0755 /jffs/scripts/services-start
fi
`
	case "generic_systemd":
		enable = fmt.Sprintf(`
[ ! -e /etc/systemd/system/unblock.service ] && [ ! -L /etc/systemd/system/unblock.service ] || exit 81
cat > /etc/systemd/system/unblock.service <<'UNBLOCK_UNIT'
[Unit]
Description=UNBLOCK Router Routing Service
After=network-online.target

[Service]
Type=forking
ExecStart=%s/start.sh
ExecStop=%s/stop.sh
Restart=on-failure

[Install]
WantedBy=multi-user.target
UNBLOCK_UNIT
systemctl daemon-reload
systemctl enable unblock.service
`, base, base)
		disable = `
if [ ! -L /etc/systemd/system/unblock.service ] && grep -Fxq "ExecStart=$BASE/start.sh" /etc/systemd/system/unblock.service && command -v systemctl >/dev/null 2>&1; then
    systemctl stop unblock.service 2>/dev/null || :
    systemctl disable unblock.service 2>/dev/null || :
    rm -f /etc/systemd/system/unblock.service
    systemctl daemon-reload 2>/dev/null || :
fi
`
	default:
		enable = `
[ -f /etc/rc.local ] || printf '#!/bin/sh\nexit 0\n' > /etc/rc.local
if ! grep -Fq '# unblock-autostart' /etc/rc.local; then
    sed -i "s|^exit 0|$BASE/start.sh # unblock-autostart\\nexit 0|" /etc/rc.local 2>/dev/null || printf '%s/start.sh # unblock-autostart\n' "$BASE" >> /etc/rc.local
fi
chmod 0755 /etc/rc.local
`
		disable = `
if [ -f /etc/rc.local ]; then
    grep -Fxv "$BASE/start.sh # unblock-autostart" /etc/rc.local > /etc/rc.local.tmp || :
    mv /etc/rc.local.tmp /etc/rc.local
    chmod 0755 /etc/rc.local
fi
`
	}
	return enable, disable
}

const tunStartScript = `[ -s "$BASE/pilot-armed" ] || [ -f "$BASE/permanent.json" ] || exit 1
"$BASE/check.sh"
if [ -s "$BASE/sing-box.pid" ]; then
    read -r pid < "$BASE/sing-box.pid"
    case "$pid" in ''|*[!0-9]*) exit 1 ;; esac
    if [ "$(readlink "/proc/$pid/exe" 2>/dev/null || :)" = "$BASE/sing-box" ]; then
        exit 0
    fi
fi
"$BASE/sing-box" run -c "$BASE/config.json" </dev/null >/dev/null 2>&1 &
echo "$!" > "$BASE/sing-box.pid"
sleep 3
kill -0 "$!"
: > "$BASE/rules-owned"
`

const tunStopScript = `if [ -s "$BASE/sing-box.pid" ]; then
    read -r pid < "$BASE/sing-box.pid"
    case "$pid" in ''|*[!0-9]*) ;;
        *)
            if [ "$(readlink "/proc/$pid/exe" 2>/dev/null || :)" = "$BASE/sing-box" ]; then
                kill "$pid" 2>/dev/null || :
                sleep 1
            fi
            ;;
    esac
    rm -f "$BASE/sing-box.pid"
fi
rm -f "$BASE/rules-owned"
`

const policyUp = `[ -f "$BASE/pilot-armed" ] || exit 1
if [ -e "$BASE/rules-owned" ]; then exit 0; fi
rules=$(ip -4 rule show) || exit 74
routes=$(ip -4 route show table all) || exit 74
case "$rules" in *'lookup 100'*|*'table 100'*|*'11089:'*|*'fwmark 0x1000000'*) exit 71 ;; esac
case "$routes" in *'table 100'*) exit 71 ;; esac
`

const policyInstall = `
: > "$BASE/rules-owned"
trap 'rc=$?; "$BASE/rules-down.sh" || :; exit "$rc"' EXIT
ip -4 route add local 0.0.0.0/0 dev lo table 100 || exit 74
: > "$BASE/route-owned"
ip -4 rule add pref 11089 fwmark 0x01000000/0x01000000 table 100 || exit 74
: > "$BASE/rule-owned"
`

const policyInstallTun = `
attempt=0
while [ ! -e /sys/class/net/` + probe.TunInterface + ` ]; do
    [ "$attempt" -lt 10 ] || exit 73
    sleep 1 || exit 73
    attempt=$((attempt + 1))
done
: > "$BASE/rules-owned"
trap 'rc=$?; "$BASE/rules-down.sh" || :; exit "$rc"' EXIT
if [ -w /proc/sys/net/ipv4/conf/` + probe.TunInterface + `/rp_filter ]; then
    { printf '0\n' > /proc/sys/net/ipv4/conf/` + probe.TunInterface + `/rp_filter; } 2>/dev/null || :
fi
ip -4 route add default dev ` + probe.TunInterface + ` table 100 || exit 74
: > "$BASE/route-owned"
ip -4 rule add pref 11089 fwmark 0x01000000/0x01000000 table 100 || exit 74
: > "$BASE/rule-owned"
`

const table100Routes = `
read_table100() {
    if entries=$(ip -4 route show table 100 2>/dev/null); then
        printf '%s' "$entries"
        return
    fi
    entries=$(ip -4 route show table all) || return 1
    printf '%s\n' "$entries" | grep -E '` + probe.PilotRouteCollision + `' || [ "$?" -eq 1 ]
}
`

const table100LocalRoute = `^local[[:space:]]+(default|0\.0\.0\.0/0)[[:space:]]+dev[[:space:]]+lo([[:space:]]|$)`
const table100TunRoute = `^(default|0\.0\.0\.0/0)[[:space:]]+dev[[:space:]]+` + probe.TunInterface + `([[:space:]]|$)`

const policyDown = table100Routes + `
rules=$(ip -4 rule show)
if [ -f "$BASE/rule-owned" ] && printf '%s\n' "$rules" | grep -Eq '` + probe.PilotRuleSelector + `'; then
    ip -4 rule del pref 11089 fwmark 0x01000000/0x01000000 table 100
fi
routes=$(read_table100)
if [ -f "$BASE/route-owned" ] && [ -n "$routes" ]; then
    selected=$(printf '%s\n' "$routes" | grep -E '` + table100LocalRoute + `' || :)
    if [ -n "$selected" ] && [ "$(printf '%s\n' "$selected" | wc -l)" -eq 1 ]; then
        if ! ip -4 route del local 0.0.0.0/0 dev lo table 100; then
            ip -4 route del local default dev lo table 100
        fi
    fi
fi
rules=$(ip -4 rule show)
routes=$(read_table100)
if printf '%s\n' "$rules" | grep -Eq '` + probe.PilotRuleCollision + `'; then exit 45; fi
if [ -n "$routes" ]; then exit 46; fi
rm -f "$BASE/rule-owned" "$BASE/route-owned" "$BASE/rules-owned"
`

const policyDownTun = table100Routes + `
rules=$(ip -4 rule show)
if [ -f "$BASE/rule-owned" ] && printf '%s\n' "$rules" | grep -Eq '` + probe.PilotRuleSelector + `'; then
    ip -4 rule del pref 11089 fwmark 0x01000000/0x01000000 table 100
fi
routes=$(read_table100)
if [ -f "$BASE/route-owned" ] && [ -n "$routes" ]; then
    selected=$(printf '%s\n' "$routes" | grep -E '` + table100TunRoute + `' || :)
    if [ -n "$selected" ] && [ "$(printf '%s\n' "$selected" | wc -l)" -eq 1 ]; then
        if ! ip -4 route del default dev ` + probe.TunInterface + ` table 100 2>/dev/null; then
            ip -4 route del 0.0.0.0/0 dev ` + probe.TunInterface + ` table 100 2>/dev/null || :
        fi
    fi
fi
rules=$(ip -4 rule show)
routes=$(read_table100)
if printf '%s\n' "$rules" | grep -Eq '` + probe.PilotRuleCollision + `'; then exit 45; fi
if [ -n "$routes" ]; then exit 46; fi
rm -f "$BASE/rule-owned" "$BASE/route-owned" "$BASE/rules-owned"
`

// iptablesTun implements Policy-Routed TUN + NAT bypass + FORWARD ACCEPT + NAT DNS REDIRECT
// modeled on the proven Xiaomi AX6000 RA72 (Linux 4.4.60 + pppoe-wan + ECM) architecture.
func iptablesTun(n Network) (string, string) {
	iface := n.Iface()
	tun := probe.TunInterface
	tag := "unblock-pilot-v1"
	src := fmt.Sprintf("-s %s/32 ", n.Pilot)
	dst := fmt.Sprintf("-d %s/32 ", n.Pilot)
	if n.WholeLAN {
		tag = "unblock-lan-v1"
		src = ""
		dst = ""
	}
	hookArgs := fmt.Sprintf("PREROUTING -i %s %s-m comment --comment %s -j UNBLOCK", iface, src, tag)
	bypassArgs := fmt.Sprintf("PREROUTING -i %s %s-m mark --mark 0x01000000/0x01000000 -m comment --comment %s -j ACCEPT", iface, src, tag)
	fwdOutArgs := fmt.Sprintf("FORWARD -i %s -o %s %s-m mark --mark 0x01000000/0x01000000 -m comment --comment %s -j ACCEPT", iface, tun, src, tag)
	fwdBackArgs := fmt.Sprintf("FORWARD -i %s -o %s %s-m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment %s -j ACCEPT", tun, iface, dst, tag)
	tunInput := fmt.Sprintf("INPUT -i %s -m comment --comment %s -j ACCEPT", tun, tag)
	tunMSS := fmt.Sprintf("FORWARD -o %s -p tcp --tcp-flags SYN,RST SYN -m comment --comment %s -j TCPMSS --clamp-mss-to-pmtu", tun, tag)

	var up strings.Builder
	if n.UseIpset {
		up.WriteString(ipsetDNSPaths(n.DnsmasqConfDir))
	}
	up.WriteString("if iptables -t mangle -S UNBLOCK >/dev/null 2>&1; then exit 72; fi\n")
	up.WriteString(policyInstallTun)
	if n.UseIpset {
		up.WriteString(ipsetUp)
	}
	up.WriteString("iptables -t mangle -N UNBLOCK || exit 75\n: > \"$BASE/chain-owned\"\n")
	fmt.Fprintf(&up, "iptables -t mangle -A UNBLOCK -d %s/32 -j RETURN || exit 75\n", n.Upstream)
	up.WriteString("iptables -t mangle -A UNBLOCK -m addrtype --dst-type LOCAL -j RETURN || exit 75\n")
	for _, cidr := range excludedTun {
		fmt.Fprintf(&up, "iptables -t mangle -A UNBLOCK -d %s -j RETURN || exit 75\n", cidr)
	}
	for _, proto := range []string{"tcp", "udp"} {
		fmt.Fprintf(&up, "iptables -t mangle -A UNBLOCK %s || exit 75\n", tunMarkArgs(proto, n.UseIpset))
	}
	fmt.Fprintf(&up, "iptables -t filter -I %s || exit 75\n", fwdOutArgs)
	fmt.Fprintf(&up, "iptables -t filter -I %s || exit 75\n", fwdBackArgs)
	fmt.Fprintf(&up, "iptables -t nat -I %s || exit 75\n", bypassArgs)
	if n.UseIpset {
		fmt.Fprintf(&up, "iptables -t filter -I %s || exit 75\n", tunInput)
		fmt.Fprintf(&up, "iptables -t mangle -I %s 2>/dev/null || :\n", tunMSS)
	} else if n.RouterIP.Is4() {
		rip := n.RouterIP.String()
		for _, proto := range []string{"tcp", "udp"} {
			fmt.Fprintf(&up, "iptables -t filter -I INPUT -i %s %s-d %s/32 -p %s --dport %d -m conntrack --ctstate DNAT -m comment --comment %s -j ACCEPT || exit 75\n", iface, src, rip, proto, DNSPort, tag)
			fmt.Fprintf(&up, "iptables -t nat -I PREROUTING -i %s %s-d %s/32 -p %s --dport 53 -m comment --comment %s -j REDIRECT --to-ports %d || exit 75\n", iface, src, rip, proto, tag, DNSPort)
		}
	}
	fmt.Fprintf(&up, "iptables -t mangle -I %s || exit 75\n", hookArgs)
	if n.UseIpset {
		up.WriteString(ipsetInstallDNS)
	}
	up.WriteString("trap - EXIT\n")

	var down strings.Builder
	if n.UseIpset {
		down.WriteString(ipsetDNSPaths(n.DnsmasqConfDir))
	}
	down.WriteString(iptablesDeleteRule + `
if [ -f "$BASE/chain-owned" ]; then
`)
	fmt.Fprintf(&down, "    if iptables -t mangle -S UNBLOCK >/dev/null 2>&1; then\n        del_ipt mangle %s\n    fi\n", hookArgs)
	if n.UseIpset {
		fmt.Fprintf(&down, `    del_ipt filter %s
    forward=$(iptables -t mangle -S FORWARD)
    if printf '%%s\n' "$forward" | grep -F -- '-o %s ' | grep -Eq -- '--comment "?%s"? -j TCPMSS([[:space:]]|$)'; then
        del_ipt mangle %s
    fi
`, tunInput, tun, tag, tunMSS)
	} else if n.RouterIP.Is4() {
		rip := n.RouterIP.String()
		for _, proto := range []string{"tcp", "udp"} {
			fmt.Fprintf(&down, "    del_ipt nat PREROUTING -i %s %s-d %s/32 -p %s --dport 53 -m comment --comment %s -j REDIRECT --to-ports %d\n", iface, src, rip, proto, tag, DNSPort)
			fmt.Fprintf(&down, "    del_ipt filter INPUT -i %s %s-d %s/32 -p %s --dport %d -m conntrack --ctstate DNAT -m comment --comment %s -j ACCEPT\n", iface, src, rip, proto, DNSPort, tag)
		}
	}
	fmt.Fprintf(&down, "    del_ipt nat %s\n", bypassArgs)
	fmt.Fprintf(&down, "    del_ipt filter %s\n", fwdOutArgs)
	fmt.Fprintf(&down, "    del_ipt filter %s\n", fwdBackArgs)
	down.WriteString(`    chains=$(iptables -t mangle -S)
    if printf '%s\n' "$chains" | grep -Fx -- '-N UNBLOCK' >/dev/null; then
        iptables -t mangle -F UNBLOCK
        iptables -t mangle -X UNBLOCK
    fi
fi
chains=$(iptables -t mangle -S)
if printf '%s\n' "$chains" | grep -Fx -- '-N UNBLOCK' >/dev/null; then exit 47; fi
rm -f "$BASE/chain-owned"
`)
	if n.UseIpset {
		down.WriteString(ipsetDown)
	}
	return up.String(), down.String()
}

// iptables -C can return 2 for an absent chain or target. Callers establish
// that those exist before checking rules that refer to them.
const iptablesDeleteRule = `del_ipt() {
    tbl=$1; shift
    while :; do
        if iptables -t "$tbl" -C "$@" 2>/dev/null; then
            iptables -t "$tbl" -D "$@" || return 1
        else
            [ "$?" -eq 1 ]
            return
        fi
    done
}
`

func tunMarkArgs(protocol string, useIpset bool) string {
	args := "-p " + protocol
	if useIpset {
		args += " -m set --match-set unblock dst"
	}
	return args + " -j MARK --set-xmark 0x01000000/0x01000000"
}

func nftablesTun(n Network) (string, string) {
	iface := n.Iface()
	tun := probe.TunInterface
	inboundRule := fmt.Sprintf(`iifname "%s" ip saddr %s jump pilot`, iface, n.Pilot)
	fwdOut := fmt.Sprintf(`iifname "%s" oifname "%s" ip saddr %s meta mark & 0x01000000 == 0x01000000 accept`, iface, tun, n.Pilot)
	fwdBack := fmt.Sprintf(`iifname "%s" oifname "%s" ip daddr %s ct state established,related accept`, tun, iface, n.Pilot)
	dnsRule := ""
	if n.WholeLAN {
		inboundRule = fmt.Sprintf(`iifname "%s" jump pilot`, iface)
		fwdOut = fmt.Sprintf(`iifname "%s" oifname "%s" meta mark & 0x01000000 == 0x01000000 accept`, iface, tun)
		fwdBack = fmt.Sprintf(`iifname "%s" oifname "%s" ct state established,related accept`, tun, iface)
	}
	if n.RouterIP.Is4() {
		srcMatch := ""
		if !n.WholeLAN {
			srcMatch = fmt.Sprintf("ip saddr %s ", n.Pilot)
		}
		dnsRule = fmt.Sprintf(`
  chain dns_redir {
    type nat hook prerouting priority dstnat; policy accept;
    iifname "%s" %sip daddr %s meta l4proto { tcp, udp } th dport 53 redirect to :%d
  }`, iface, srcMatch, n.RouterIP.String(), DNSPort)
	}
	up := fmt.Sprintf(`if nft list table inet unblock >/dev/null 2>&1; then exit 72; fi
%s
nft -f - <<'UNBLOCK_NFT' || exit 76
create table inet unblock
table inet unblock {
  chain inbound {
    type filter hook prerouting priority mangle; policy accept;
    %s
  }
  chain pilot {
    ip daddr %s return
    fib daddr type local return
    ip daddr { %s } return
    meta l4proto { tcp, udp } meta mark set meta mark | 0x01000000 accept
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
    %s
    %s
  }%s
}
UNBLOCK_NFT
: > "$BASE/chain-owned"
trap - EXIT
`, policyInstallTun, inboundRule, n.Upstream, strings.Join(excludedTun, ", "), fwdOut, fwdBack, dnsRule)
	return up, `if [ -f "$BASE/chain-owned" ]; then
    tables=$(nft list tables)
    if printf '%s\n' "$tables" | grep -Fx 'table inet unblock' >/dev/null; then
        nft delete table inet unblock
    fi
fi
tables=$(nft list tables)
if printf '%s\n' "$tables" | grep -Fx 'table inet unblock' >/dev/null; then exit 47; fi
rm -f "$BASE/chain-owned"
`
}

func iptables(n Network) (string, string) {
	iface := n.Iface()
	var jump string
	if n.WholeLAN {
		jump = fmt.Sprintf("-i %s -m comment --comment unblock-lan-v1 -j UNBLOCK", iface)
	} else {
		jump = fmt.Sprintf("-i %s -s %s/32 -m comment --comment unblock-pilot-v1 -j UNBLOCK", iface, n.Pilot)
	}
	var up strings.Builder
	up.WriteString("if iptables -t mangle -S UNBLOCK >/dev/null 2>&1; then exit 72; fi\n")
	up.WriteString(policyInstall)
	up.WriteString("iptables -t mangle -N UNBLOCK || exit 75\n: > \"$BASE/chain-owned\"\n")
	fmt.Fprintf(&up, "iptables -t mangle -A UNBLOCK -d %s/32 -j RETURN || exit 75\n", n.Upstream)
	up.WriteString("iptables -t mangle -A UNBLOCK -p tcp -m multiport --dports 22,80,443 -m addrtype --dst-type LOCAL -j RETURN || exit 75\n")
	for _, proto := range []string{"tcp", "udp"} {
		fmt.Fprintf(&up, "iptables -t mangle -A UNBLOCK -p %s --dport 53 -j TPROXY --on-port %d --tproxy-mark 0x01000000/0x01000000 || exit 75\n", proto, n.Port)
	}
	for _, cidr := range excluded {
		fmt.Fprintf(&up, "iptables -t mangle -A UNBLOCK -d %s -j RETURN || exit 75\n", cidr)
	}
	up.WriteString("iptables -t mangle -A UNBLOCK -m addrtype --dst-type LOCAL -j RETURN || exit 75\n")
	for _, proto := range []string{"tcp", "udp"} {
		fmt.Fprintf(&up, "iptables -t mangle -A UNBLOCK -p %s -j TPROXY --on-port %d --tproxy-mark 0x01000000/0x01000000 || exit 75\n", proto, n.Port)
	}
	fmt.Fprintf(&up, "iptables -t mangle -I PREROUTING 1 %s || exit 75\ntrap - EXIT\n", jump)
	down := iptablesDeleteRule + fmt.Sprintf(`if [ -f "$BASE/chain-owned" ]; then
    if iptables -t mangle -S UNBLOCK >/dev/null 2>&1; then
        del_ipt mangle PREROUTING %s
        iptables -t mangle -F UNBLOCK
        iptables -t mangle -X UNBLOCK
    fi
fi
chains=$(iptables -t mangle -S)
if printf '%%s\n' "$chains" | grep -Fx -- '-N UNBLOCK' >/dev/null; then exit 47; fi
rm -f "$BASE/chain-owned"
`, jump)
	return up.String(), down
}

func nftables(n Network) (string, string) {
	iface := n.Iface()
	inboundRule := fmt.Sprintf(`iifname "%s" ip saddr %s jump pilot`, iface, n.Pilot)
	if n.WholeLAN {
		inboundRule = fmt.Sprintf(`iifname "%s" jump pilot`, iface)
	}
	up := fmt.Sprintf(`if nft list table inet unblock >/dev/null 2>&1; then exit 72; fi
%s
nft -f - <<'UNBLOCK_NFT' || exit 76
create table inet unblock
table inet unblock {
  chain inbound {
    type filter hook prerouting priority mangle; policy accept;
    %s
  }
  chain pilot {
    ip daddr %s return
    fib daddr type local tcp dport { 22, 80, 443 } return
    meta l4proto { tcp, udp } th dport 53 tproxy ip to :%d meta mark set meta mark | 0x01000000 accept
    ip daddr { %s } return
    fib daddr type local return
    meta l4proto { tcp, udp } tproxy ip to :%d meta mark set meta mark | 0x01000000 accept
  }
}
UNBLOCK_NFT
: > "$BASE/chain-owned"
trap - EXIT
`, policyInstall, inboundRule, n.Upstream, n.Port, strings.Join(excluded, ", "), n.Port)
	return up, `if [ -f "$BASE/chain-owned" ]; then
    tables=$(nft list tables)
    if printf '%s\n' "$tables" | grep -Fx 'table inet unblock' >/dev/null; then
        nft delete table inet unblock
    fi
fi
tables=$(nft list tables)
if printf '%s\n' "$tables" | grep -Fx 'table inet unblock' >/dev/null; then exit 47; fi
rm -f "$BASE/chain-owned"
`
}

const verifyScript = `
pid=""
for proc in /proc/[0-9]*; do
    if [ "$(readlink "$proc/exe" 2>/dev/null || :)" = "$BASE/sing-box" ]; then
        pid=${proc##*/}
        break
    fi
done
running=0
sleep 3
if [ -n "$pid" ] && [ "$(readlink "/proc/$pid/exe" 2>/dev/null || :)" = "$BASE/sing-box" ]; then
    running=1
fi
printf 'service_running=%s\n' "$running"
[ "$running" -eq 1 ] || exit 0
dns_code=unavailable
if command -v nslookup >/dev/null 2>&1 && command -v timeout >/dev/null 2>&1; then
    if timeout 1 sh -c 'exit 0' >/dev/null 2>&1; then
        set -- 5
    elif timeout -t 1 sh -c 'exit 0' >/dev/null 2>&1; then
        set -- -t 5
    else
        set --
    fi
    if [ "$#" -gt 0 ]; then
        dns_code=0
        timeout "$@" nslookup example.com 127.0.0.1 >/dev/null 2>&1 || dns_code=$?
        if [ "$dns_code" -ne 0 ]; then
            address=${DNS_BIND:-}
            if [ -z "$address" ] || [ "$address" = 127.0.0.1 ]; then address=${ROUTER_ADDR:-}; fi
            if [ -n "$address" ] && [ "$address" != 127.0.0.1 ]; then
                dns_code=0
                timeout "$@" nslookup example.com "$address" >/dev/null 2>&1 || dns_code=$?
            fi
        fi
    fi
fi
case "$dns_code" in
    0) echo 'dns_ok=1' ;;
    unavailable) echo 'dns_ok=unknown' ;;
    *) echo 'dns_ok=0' ;;
esac
printf 'dns_probe_code=%s\n' "$dns_code"

probe_https() {
    code=unavailable
    http=""
    if command -v curl >/dev/null 2>&1; then
        code=0
        http=$(curl -q -4 -fsSI --max-time 12 -o /dev/null -w '%{http_code}' "$@" https://example.com/ 2>/dev/null) || code=$?
    fi
}
report_https() {
    kind=$1
    shift
    ok=0
    case "$code" in
        0) case "$http" in 2[0-9][0-9]) ok=1 ;; esac ;;
        unavailable) ok=unknown ;;
        35|51|60)
            # A different TLS origin can distinguish a rejected certificate on
            # example.com from a failure of this route. Never retry unverified.
            fallback_code=0
            fallback_http=$(curl -q -4 -fsS --max-time 5 -o /dev/null -w '%{http_code}' "$@" https://1.1.1.1/cdn-cgi/trace 2>/dev/null) || fallback_code=$?
            if [ "$fallback_code" = 0 ] && [ "$fallback_http" = 200 ]; then ok=1; fi
            printf '%s_fallback_curl_code=%s\n' "$kind" "$fallback_code"
            case "$fallback_http" in
                [1-5][0-9][0-9]) printf '%s_fallback_http_status=%s\n' "$kind" "$fallback_http" ;;
            esac
            ;;
    esac
    printf '%s_https_ok=%s\n%s_curl_code=%s\n' "$kind" "$ok" "$kind" "$code"
    case "$http" in
        [1-5][0-9][0-9]) printf '%s_http_status=%s\n' "$kind" "$http" ;;
    esac
}
clock=$(date +%s 2>/dev/null || :)
case "$clock" in ''|*[!0-9]*) ;; *) printf 'router_epoch=%s\n' "$clock" ;; esac
(probe_https --noproxy '*'; report_https direct --noproxy '*') &
direct_pid=$!
set -- --noproxy '' -x http://127.0.0.1:17893
probe_https "$@"
printf 'tunnel_http_proxy_code=%s\n' "$code"
if [ "$code" != 0 ] && [ "$code" != unavailable ]; then
    set -- --noproxy '' --socks5-hostname 127.0.0.1:17893
    probe_https "$@"
fi
report_https tunnel "$@"
if [ "$code" = unavailable ]; then
    echo 'tunnel_dns_ok=unknown'
else
    if [ "$code" = 7 ]; then set -- --noproxy '' -x http://127.0.0.1:17893; fi
    # Primary: binary DoH directly to 1.1.1.1 (no hostname resolution needed, proven on MiWiFi).
    dns_proxy_code=0
    curl -q -4 -fsS --max-time 10 "$@" -H 'accept: application/dns-message' -o /dev/null 'https://1.1.1.1/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE' 2>/dev/null || dns_proxy_code=$?
    if [ "$dns_proxy_code" -ne 0 ]; then
        dns_proxy_code=0
        answer=$(curl -q -4 -fsS --max-time 6 --max-filesize 8192 "$@" 'https://dns.google/resolve?name=example.com&type=A' 2>/dev/null) || dns_proxy_code=$?
        if [ "$dns_proxy_code" -eq 0 ] && printf '%s\n' "$answer" | tr -d '[:space:]' | grep -Eq '"Status":0[,}]'; then
            dns_proxy_code=0
        elif [ "$dns_proxy_code" -eq 0 ]; then
            dns_proxy_code=1
        fi
    fi
    printf 'tunnel_dns_curl_code=%s\n' "$dns_proxy_code"
    if [ "$dns_proxy_code" -eq 0 ]; then
        echo 'tunnel_dns_ok=1'
    else
        echo 'tunnel_dns_ok=0'
    fi
fi
wait "$direct_pid"
`

const watchdogScript = `
case "${1:-}" in
    arm)
        [ ! -e "$BASE/pilot-armed" ] || exit 1
        command -v nohup >/dev/null 2>&1 || exit 1
        nohup "$BASE/watchdog.sh" countdown </dev/null >/dev/null 2>&1 &
        child=$!
        attempt=0
        while [ "$attempt" -lt 5 ]; do
            kill -0 "$child" 2>/dev/null || exit 1
            if [ "$(cat "$BASE/pilot-armed" 2>/dev/null || :)" = "$child" ]; then exit 0; fi
            sleep 1
            attempt=$((attempt + 1))
        done
        exit 1
        ;;
    countdown)
        (set -C; echo "$$" > "$BASE/pilot-armed") || exit 1
        sleep 60
        "$BASE/rollback.sh"
        ;;
    *) exit 2 ;;
esac
`

// Keep the list explicit: a backup or foreign file is never a cleanup target.
const installedFiles = "config.json permanent.json domains.txt dnsmasq-unblock.conf ipset-static.restore stop.sh rules-down.sh rules-up.sh check.sh start.sh verify.sh enable-autostart.sh uninstall.sh sing-box sing-box.gz sing-box.pid rules-owned route-owned rule-owned chain-owned dnsmasq-owned ipset-owned .domains-update.lock cron.tmp"

const RemoveInstallationFiles = "for name in " + installedFiles + `; do
    rm -f "$BASE/$name" || exit 81
done
rmdir "$BASE" || exit 81
`
const UninstallGuard = `
[ ! -e /tmp/unblock-lease-v1 ] && [ ! -L /tmp/unblock-lease-v1 ] || exit 81
[ -d "$BASE" ] && [ ! -L "$BASE" ] && [ -f "$BASE/permanent.json" ] && [ -x "$BASE/uninstall.sh" ] || exit 81
[ ! -L "$BASE/.domains-update.lock" ] || exit 81
exec 8>>"$BASE/.domains-update.lock"
flock -n -x 8 || exit 81
for item in "$BASE"/* "$BASE"/.[!.]* "$BASE"/..?*; do
    [ ! -L "$item" ] || exit 81
    [ -e "$item" ] || continue
    [ -f "$item" ] || exit 81
    owned=0
    for name in ` + installedFiles + `; do
        if [ "$item" = "$BASE/$name" ]; then owned=1; break; fi
    done
    [ "$owned" = 1 ] || exit 81
done
`
