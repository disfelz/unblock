package orchestrator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"

	"github.com/disfelz/unblock/internal/backup"
	"github.com/disfelz/unblock/internal/drivers"
	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
)

// RecoverLockedPilot terminates only an explicitly named legacy pilot log
// reader whose identity and open descriptors still match an owned pilot.
func (o *Orchestrator) RecoverLockedPilot(ctx context.Context, cfg transport.Config, pid int, pilotIP, snapshot string, confirmed bool) (*RollbackResult, error) {
	ip, err := netip.ParseAddr(pilotIP)
	if !confirmed || pid <= 1 || err != nil || !ip.Is4() || !ip.IsPrivate() || snapshot == "" {
		return nil, errors.New("укажите PID процесса журнала, IPv4 пилота, снимок до пилота и подтверждение отката")
	}
	c, err := transport.Dial(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return o.recoverLockedPilot(ctx, c, cfg.Host, pid, ip.String(), snapshot)
}

func (o *Orchestrator) recoverLockedPilot(ctx context.Context, c pilotSSH, host string, pid int, pilotIP, snapshot string) (*RollbackResult, error) {
	o.emit("probe", "Сверка паспорта и владельца блокировки", 20)
	p, err := probe.Inspect(ctx, c, host)
	if err != nil {
		return nil, err
	}
	if p.OSType != probe.OSMiWiFiStock || p.Model != "RA72" || p.FirmwareVersion != "1.0.122" || p.Firewall != probe.FirewallIptables {
		return nil, errors.New("операция восстановления предназначена для MiWiFi RA72 1.0.122")
	}
	if !p.PilotStatePresent && p.PilotNetworkState == "clear" {
		if err := checked(ctx, c, "проверка завершения отката", cleanCheck(p), nil); err != nil {
			return nil, err
		}
		return &RollbackResult{Status: "already_clear", Clean: true}, nil
	}
	if len(p.PilotLockHolders) != 1 {
		return nil, errors.New("не удалось подтвердить единственного владельца блокировки; сигналы процессам не отправлены")
	}
	reader := p.PilotLockHolders[0]
	if reader.PID != pid || reader.Role != "log_reader" || reader.StartTicks == 0 {
		return nil, errors.New("PID, время запуска или роль процесса журнала не подтверждены")
	}
	if err := backup.CheckRouteRecoveryBaseline(snapshot, p); err != nil {
		return nil, err
	}
	marker, err := c.ReadFile(ctx, drivers.LeaseDir+"/owner.json", 4096)
	if err != nil {
		return nil, err
	}
	record, _, err := rollbackPlan(marker, p, "miwifi_stock")
	if err != nil {
		return nil, err
	}
	if record.Pilot != pilotIP || record.Firewall != "iptables" {
		return nil, errors.New("запись владельца относится к другому пилоту")
	}
	mirror, err := c.ReadFile(ctx, record.Base+"/owner.json", 4096)
	if err != nil || !bytes.Equal(marker, mirror) {
		return nil, errors.New("записи владельца пилота не совпадают")
	}
	o.emit("rollback", "Освобождение блокировки процесса журнала пилота", 45)
	if err := checked(ctx, c, "завершение подтверждённого процесса журнала", releasePilotLogger(record.Base, pilotIP, marker, reader), nil); err != nil {
		return nil, err
	}
	result, err := o.rollbackWithRecovery(ctx, c, host, snapshot)
	if err != nil {
		return nil, fmt.Errorf("процессу журнала отправлен TERM; результат очистки: %w", err)
	}
	result.Status = "locked_pilot_rolled_back"
	return result, nil
}

func releasePilotLogger(base, pilotIP string, marker []byte, reader probe.PilotLockHolder) string {
	return "set -eu\nBASE=" + transport.ShellQuote(base) + "\nexpected=" + transport.ShellQuote(string(marker)) +
		"\npid=" + strconv.Itoa(reader.PID) + "\nexpected_start=" + strconv.FormatUint(reader.StartTicks, 10) + "\n" +
		"pilot=" + transport.ShellQuote(pilotIP) + "\n" + releasePilotLoggerScript
}

const releasePilotLoggerScript = `
[ "$(id -u)" -eq 0 ] || exit 41
lease=/tmp/unblock-lease-v1
log=/tmp/unblock-pilot.log
proc="/proc/$pid"
[ -f "$BASE/log-owned" ] && [ -p "$BASE/log-input" ] && [ -f "$log" ] && [ ! -L "$log" ] || exit 51
[ "$(cat "$BASE/owner.json")" = "$expected" ] && [ "$(cat "$lease/owner.json")" = "$expected" ] || exit 53
[ -f "$BASE/rules-owned" ] && [ -f "$BASE/chain-owned" ] || exit 53
iptables -w 2 -t mangle -C PREROUTING -i br-lan -s "$pilot/32" -m comment --comment unblock-pilot-v1 -j UNBLOCK >/dev/null 2>&1 || exit 53
start_ticks() {
    stat=$(cat "$proc/stat") || return 1
    fields=${stat##*) }
    set -- $fields
    [ "$#" -ge 20 ] || return 1
    printf '%s\n' "${20}"
}
[ "$(start_ticks)" = "$expected_start" ] || exit 51
case "$(readlink "$proc/exe")" in /bin/busybox|/bin/sh|/bin/ash) ;; *) exit 51 ;; esac
[ "$(awk '$1=="Uid:" {print $2,$3;exit}' "$proc/status")" = '0 0' ] || exit 51
[ "$(readlink "$proc/fd/0")" = "$BASE/log-input" ] && [ "$(readlink "$proc/fd/1")" = "$log" ] || exit 51
handles=$(LC_ALL=C ls -l "$proc/fd") || exit 51
printf '%s\n' "$handles" | grep -Eq ' -> /tmp/unblock-lease-v1/lock$' || exit 51
[ "$(start_ticks)" = "$expected_start" ] || exit 51
kill -TERM "$pid"
`
