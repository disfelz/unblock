package drivers

import (
	"fmt"
	"path"
	"strings"

	"github.com/disfelz/unblock/internal/artifacts"
	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
)

const LeaseDir = "/tmp/unblock-lease-v1"
const TmpDir = "/tmp/unblock-pilot"
const RuntimeDir = "/tmp/unblock-bin"
const PilotLogPath = "/tmp/unblock-pilot.log"

func PilotPlan(driver, base string, p *probe.DevicePassport, n Network, strategy artifacts.StorageStrategy) (Plan, error) {
	if strategy == artifacts.TmpPilot {
		base = TmpDir
	}
	plan, err := Render(driver, base, p, n, p.OSType == probe.OSOpenWrt)
	if err != nil {
		return plan, err
	}
	plan.PilotOnly = true
	plan.StorageStrategy = strategy
	plan.BinaryPath = path.Join(base, "sing-box")
	plan.RuntimeBinaryPath = plan.BinaryPath
	if strategy == artifacts.PersistentGzip {
		plan.BinaryPath += ".gz"
		plan.RuntimeBinaryPath = RuntimeDir + "/sing-box"
	}
	// Both TPROXY and TUN use the same lease, watchdog, and sanitized logging wrappers.
	header := "#!/bin/sh\nset -eu\numask 077\nBASE=" + transport.ShellQuote(base) + "\nRUN_BIN=" + transport.ShellQuote(plan.RuntimeBinaryPath) + "\nLEASE=" + transport.ShellQuote(LeaseDir) + "\nPILOT_LOG=" + transport.ShellQuote(PilotLogPath) + "\n"
	delete(plan.Files, "init.d/unblock")
	plan.Files["check.sh"] = header + checkPilot
	plan.Files["start.sh"] = header + pilotLock + detachService + pilotLog + pilotStart
	plan.Files["stop.sh"] = header + pilotStop
	plan.Files["verify.sh"] = header + "DNS_BIND=" + transport.ShellQuote(p.DNSListenAddr) + "\nROUTER_ADDR=" + transport.ShellQuote(p.Host) + "\n" + timerAlive + strings.ReplaceAll(verifyScript, "$BASE/sing-box", "$RUN_BIN") + timerAlive
	plan.Files["watchdog.sh"] = header + detachService + pilotWatchdog
	plan.Files["rollback.sh"] = header + pilotLock + pilotRollback
	// Guard against accidental local profile exposure on the LAN.
	if plan.Mechanism == "iptables" || plan.Mechanism == "tun_iptables" {
		plan.Files["rules-up.sh"] = strings.ReplaceAll(plan.Files["rules-up.sh"], "iptables -t", "iptables -w 2 -t")
		plan.Files["rules-down.sh"] = strings.ReplaceAll(plan.Files["rules-down.sh"], "iptables -t", "iptables -w 2 -t")
	}
	return plan, nil
}

const pilotLock = `
[ -d "$LEASE" ] && [ -f "$BASE/owner.json" ] || exit 1
exec 9< "$LEASE/lock"
` + transport.WaitForPilotLock + `trap 'flock -u 9 2>/dev/null || :' EXIT
[ -f "$BASE/owner.json" ] && cmp -s "$BASE/owner.json" "$LEASE/owner.json" || exit 1
`

const checkPilot = `
if [ "$RUN_BIN" != "$BASE/sing-box" ] && [ ! -x "$RUN_BIN" ]; then
    RUNTIME=${RUN_BIN%/*}
    mkdir -m 700 "$RUNTIME" || exit 1
    : > "$BASE/runtime-owned"
    trap 'rm -f "$RUN_BIN.tmp"' EXIT
    if command -v gzip >/dev/null 2>&1; then
        gzip -dc "$BASE/sing-box.gz" > "$RUN_BIN.tmp"
    else
        gunzip -c "$BASE/sing-box.gz" > "$RUN_BIN.tmp"
    fi
    chmod 0700 "$RUN_BIN.tmp"
    mv "$RUN_BIN.tmp" "$RUN_BIN"
fi
"$RUN_BIN" check -c "$LEASE/config.json" >/dev/null 2>&1
`

const timerAlive = `
read -r timer < "$BASE/pilot-armed"
case "$timer" in ''|*[!0-9]*) exit 1 ;; esac
[ "$timer" -gt 1 ] && kill -0 "$timer" 2>/dev/null
tr '\000' ' ' < "/proc/$timer/cmdline" | grep -F "$BASE/watchdog.sh countdown" >/dev/null
`

// The caller closes the SSH transport that armed the timer and independently
// checks its identity before it permits installation of network rules.
const detachService = `
detach() {
    trap '' HUP
    if command -v setsid >/dev/null 2>&1; then
        exec setsid "$@"
    fi
    exec "$@"
}
`

const pilotWatchdog = `
case "${1:-}" in
    arm)
        [ ! -e "$BASE/pilot-armed" ] || exit 1
        (
            exec 9<&-
            detach "$BASE/watchdog.sh" countdown </dev/null >/dev/null 2>&1
        ) &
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
    confirm)
` + timerAlive + `
        ;;
    countdown)
        owner=$(cat "$BASE/owner.json")
        (set -C; echo "$$" > "$BASE/pilot-armed") || exit 1
        sleep 60
        exec "$BASE/rollback.sh" "$owner"
        ;;
    *) exit 2 ;;
esac
`

// Keep only fixed diagnostic categories. No engine text is written to disk.
const pilotLog = `
sanitize_log() {
    count=0
    while IFS= read -r line; do
        [ "$count" -lt 200 ] || continue
        case "$line" in
            *certificate*|*x509*|*handshake*) event=tls_handshake ;;
            *timeout*|*deadline*) event=timeout ;;
            *connection\ refused*) event=connection_refused ;;
            *network\ is\ unreachable*|*no\ route*) event=network_unreachable ;;
            *auth*|*invalid\ user*) event=authentication ;;
            *dns*|*DNS*|*lookup*) event=dns_resolution ;;
            *bind*|*interface*|*no\ such\ device*) event=interface_bind ;;
            *reset\ by\ peer*|*broken\ pipe*|*EOF*|*closed*) event=connection_reset ;;
            *reality*|*short_id*|*public_key*) event=reality_mismatch ;;
            *permission\ denied*|*operation\ not\ permitted*) event=permission_denied ;;
            *FATAL*|*fatal*) event=engine_fatal ;;
            *) event=engine_warning ;;
        esac
        printf '%s\n' "$event"
        count=$((count+1))
    done
}
`

const pilotStart = `
[ "$(cat "$BASE/owner.json")" = "${1:-}" ] || exit 1
[ ! -e "$BASE/sing-box.pid" ] || exit 1
` + timerAlive + `
mkfifo -m 600 "$BASE/log-input"
(set -C; : > "$PILOT_LOG") || exit 48
: > "$BASE/log-owned"
(
    exec 9<&-
    trap '' HUP
    sanitize_log < "$BASE/log-input" >> "$PILOT_LOG"
) &
(
    exec 9<&-
    detach "$RUN_BIN" run -c "$LEASE/config.json" </dev/null > "$BASE/log-input" 2>&1
) &
echo "$!" > "$BASE/sing-box.pid"
sleep 3
[ "$(readlink "/proc/$!/exe" 2>/dev/null || :)" = "$RUN_BIN" ]
kill -0 "$timer" 2>/dev/null
"$BASE/rules-up.sh"
`

const removePilotConfig = `
rm -f "$LEASE/config.json" "$LEASE"/config.json.tmp.*
`

const pilotStop = removePilotConfig + `
if [ -f "$BASE/rules-owned" ]; then
    "$BASE/rules-down.sh"
fi
if [ -s "$BASE/sing-box.pid" ]; then
    read -r pid < "$BASE/sing-box.pid"
    case "$pid" in ''|*[!0-9]*) exit 1 ;; esac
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
    rm -f "$BASE/sing-box.pid"
fi
rm -f "$BASE/log-input"
if [ -f "$BASE/log-owned" ]; then
    rm -f "$PILOT_LOG" "$BASE/log-owned"
fi
`

const pilotRollback = `
[ "$(cat "$BASE/owner.json")" = "${1:-}" ] || exit 1
` + removePilotConfig + `
if [ -f "$BASE/stop.sh" ]; then "$BASE/stop.sh"; else [ ! -e "$BASE/rules-owned" ] && [ ! -e "$BASE/sing-box.pid" ]; fi
if [ -f "$BASE/runtime-owned" ]; then
    rm -f "$RUN_BIN" "$RUN_BIN.tmp"
    if [ -d "${RUN_BIN%/*}" ]; then rmdir "${RUN_BIN%/*}"; fi
    rm -f "$BASE/runtime-owned"
fi
rm -f "$BASE/config.json" "$BASE/sing-box" "$BASE/sing-box.gz" "$BASE/check.sh" "$BASE/start.sh" "$BASE/verify.sh" "$BASE/rules-up.sh" "$BASE/rules-down.sh" "$BASE/watchdog.sh" "$BASE/stop.sh" "$BASE/pilot-armed"
for file in "$BASE"/*.tmp.*; do
    [ -f "$file" ] || continue
    case "${file##*/}" in
      config.json.tmp.*|sing-box.tmp.*|sing-box.gz.tmp.*|check.sh.tmp.*|start.sh.tmp.*|stop.sh.tmp.*|verify.sh.tmp.*|rules-up.sh.tmp.*|rules-down.sh.tmp.*|watchdog.sh.tmp.*|rollback.sh.tmp.*) rm -f "$file";;
    esac
done
# Preserve the metadata if a foreign file prevents cleanup.
for file in "$BASE"/* "$BASE"/.[!.]* "$BASE"/..?*; do
    [ -e "$file" ] || [ -L "$file" ] || continue
    case "${file##*/}" in owner.json|rollback.sh) ;; *) exit 1 ;; esac
done
rm -f "$BASE/owner.json" "$BASE/rollback.sh"
rmdir "$BASE"
rm -f "$LEASE/owner.json" "$LEASE/lock"
rmdir "$LEASE"
`

// Collision checks are read-only and occur again inside rules-up.
func Preflight(plan Plan, n Network, persistentDir string) string {
	iface := plan.LANInterface
	if iface == "" {
		iface = n.Iface()
	}
	cmd := "iptables -w 2 -t mangle -S"
	needle := "^-N UNBLOCK$"
	extraCheck := ""
	switch plan.Mechanism {
	case "nftables", "tun_nftables":
		cmd = "nft list tables"
		needle = "^table inet unblock$"
	case "tun":
		cmd = "true"
		needle = "^__UNBLOCK_NEVER_MATCH__$"
	}
	if plan.Mechanism == "tun_iptables" || plan.Mechanism == "tun_nftables" {
		extraCheck = "[ -c /dev/net/tun ] && [ ! -e /sys/class/net/" + probe.TunInterface + " ] || exit 44\n"
	}
	extra := extraCheck
	if plan.StorageStrategy == artifacts.PersistentGzip {
		extra += "command -v gzip >/dev/null || command -v gunzip >/dev/null\n[ ! -e " + RuntimeDir + " ] && [ ! -L " + RuntimeDir + " ]\n"
	}
	return fmt.Sprintf(`set -eu
[ "$(id -u)" -eq 0 ] || exit 41
for tool in ip flock cmp head readlink mkfifo; do command -v "$tool" >/dev/null || exit 42; done
[ ! -e %[1]s ] && [ ! -L %[1]s ] || exit 44
[ ! -e %[2]s ] && [ ! -L %[2]s ] || exit 44
[ ! -e %[3]s ] && [ ! -L %[3]s ] || exit 44
[ ! -e %[8]s ] && [ ! -L %[8]s ] || exit 44
[ ! -e %[9]s ] && [ ! -L %[9]s ] || exit 44
for aliases in /etc/iproute2/rt_tables /usr/lib/iproute2/rt_tables; do
    if [ -f "$aliases" ] && grep -Eq '^[[:space:]]*100[[:space:]]' "$aliases"; then exit 43; fi
done
%[4]s
route=$(ip -4 route get %[5]s)
case "$route" in local*|*' via '*) exit 1 ;; esac
case " $route " in *' dev '%[10]s' '*) ;; *) exit 1 ;; esac
rules=$(ip -4 rule show)
case "$rules" in *'lookup 100'*|*'11089:'*|*'fwmark 0x1000000'*) exit 1 ;; esac
routes=$(ip -4 route show table all)
case "$routes" in *'table 100'*) exit 1 ;; esac
fw=$(%[6]s)
if printf '%%s\n' "$fw" | grep -Eq %[7]s; then exit 1; fi
`, LeaseDir, transport.ShellQuote(plan.Directory), TmpDir, extra, n.Pilot, cmd, transport.ShellQuote(needle), transport.ShellQuote(persistentDir), PilotLogPath, iface)
}
