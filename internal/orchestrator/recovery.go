package orchestrator

import (
	"context"
	"errors"

	"github.com/disfelz/unblock/internal/backup"
	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
)

// RecoverOrphanRoute is an explicitly authorized recovery for one exact
// legacy RA72 route whose ownership files were removed by the old watchdog.
func (o *Orchestrator) RecoverOrphanRoute(ctx context.Context, cfg transport.Config, snapshot string, confirmed bool) (*RollbackResult, error) {
	if !confirmed || snapshot == "" {
		return nil, errors.New("укажите снимок до пилота и подтвердите удаление одного маршрута")
	}
	c, err := transport.Dial(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return o.recoverOrphanRoute(ctx, c, cfg.Host, snapshot)
}

func (o *Orchestrator) recoverOrphanRoute(ctx context.Context, c backup.Source, host, snapshot string) (*RollbackResult, error) {
	o.emit("probe", "Сверка паспорта и остатка маршрута", 20)
	p, err := probe.Inspect(ctx, c, host)
	if err != nil {
		return nil, err
	}
	if p.OSType != probe.OSMiWiFiStock || p.Model != "RA72" || p.FirmwareVersion != "1.0.122" || p.Firewall != probe.FirewallIptables {
		return nil, errors.New("операция восстановления предназначена для MiWiFi RA72 1.0.122")
	}
	ev := p.PilotNetworkEvidence
	if p.PilotStatePresent || ev.Rule != "clear" || ev.Firewall != "clear" || (ev.Route != "matches_pilot" && ev.Route != "clear") {
		return nil, errors.New("сетевое состояние не соответствует согласованному удалению одного маршрута")
	}
	if err := backup.CheckRouteRecoveryBaseline(snapshot, p); err != nil {
		return nil, err
	}
	status := "already_clear"
	if ev.Route == "matches_pilot" {
		o.emit("rollback", "Сверка и удаление одного маршрута таблицы 100", 60)
		if err := checked(ctx, c, "удаление согласованного маршрута", recoverRA72Route, nil); err != nil {
			return nil, err
		}
		status = "orphan_route_removed"
	}
	observed, err := probe.Inspect(ctx, c, host)
	if err != nil {
		return nil, err
	}
	if observed.PilotStatePresent || observed.PilotNetworkState != "clear" {
		return nil, errors.New("повторная диагностика пока не подтвердила очистку")
	}
	o.emit("done", "Пилотные пути, маршрут и правила отсутствуют", 100)
	return &RollbackResult{Status: status, Clean: true}, nil
}

// Check the state again in the command that performs the deletion. Nothing
// from the local snapshot or SSH output is interpolated as executable shell.
const recoverRA72Route = `set -eu
[ "$(id -u)" -eq 0 ] || exit 41
for dir in /tmp/unblock-lease-v1 /tmp/unblock-pilot /tmp/unblock-bin /tmp/unblock-pilot.log /data/unblock; do
    [ ! -e "$dir" ] && [ ! -L "$dir" ] || exit 44
done
rules=$(ip -4 rule show)
if printf '%s\n' "$rules" | grep -Eq '` + probe.PilotRuleCollision + `'; then exit 45; fi
fw=$(iptables-save)
if printf '%s\n' "$fw" | awk '/^\*/ {mangle=($0=="*mangle")} /^:UNBLOCK[[:space:]]/ && mangle {found=1} END {exit !found}'; then exit 47; fi
routes=$(ip -4 route show table all)
selected=$(printf '%s\n' "$routes" | grep -E '` + probe.PilotRouteCollision + `') || exit 46
[ "$(printf '%s\n' "$selected" | wc -l)" -eq 1 ] || exit 46
printf '%s\n' "$selected" | grep -Eq '` + probe.PilotRouteSelector + `' || exit 46
ip -4 route del local 0.0.0.0/0 dev lo table 100
`
