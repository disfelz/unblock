package orchestrator

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/disfelz/unblock/internal/backup"
	"github.com/disfelz/unblock/internal/drivers"
	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
)

type sshReceipt struct{ Host, Fingerprint string }
type receipt struct {
	Directory string    `json:"snapshot"`
	SavedAt   time.Time `json:"saved_at"`
}

func (o *Orchestrator) receiptPath(key sshReceipt) (string, error) {
	dir := o.backupRoot
	if dir == "" {
		root, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(root, "UNBLOCK", "backups")
	}
	return filepath.Join(dir, fmt.Sprintf("pilot-%x.json", sha256.Sum256([]byte(key.Host+"\n"+key.Fingerprint)))), nil
}
func (o *Orchestrator) savePilotReceipt(key sshReceipt, snapshot string) error {
	file, err := o.receiptPath(key)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(file), ".receipt-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	writeErr := json.NewEncoder(tmp).Encode(receipt{filepath.Base(snapshot), time.Now().UTC()})
	if err := errors.Join(writeErr, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), file)
}
func (o *Orchestrator) readPilotReceipt(key sshReceipt) string {
	file, err := o.receiptPath(key)
	if err != nil {
		return ""
	}
	info, err := os.Lstat(file)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4096 {
		return ""
	}
	raw, err := os.ReadFile(file)
	if err != nil {
		return ""
	}
	var stamp receipt
	if json.Unmarshal(raw, &stamp) != nil || stamp.Directory == "" || stamp.Directory == "." || stamp.Directory == ".." ||
		filepath.Base(stamp.Directory) != stamp.Directory || time.Since(stamp.SavedAt) > 5*time.Minute || time.Since(stamp.SavedAt) < 0 {
		return ""
	}
	return filepath.Join(filepath.Dir(file), stamp.Directory)
}

func (o *Orchestrator) monitorCleanup(ctx context.Context, cfg transport.Config, result *ApplyResult, reconnect func(context.Context) (pilotSSH, func(), error), finish <-chan struct{}) {
	end, err := time.Parse(time.RFC3339Nano, result.ExpiresAt)
	if err != nil {
		result.Status = "cleanup_unconfirmed"
		result.CleanupError = "не определён срок отката"
		return
	}
	wait := time.NewTimer(time.Until(end.Add(3 * time.Second)))
	defer wait.Stop()
	select {
	case <-ctx.Done():
		result.Status = "cleanup_unconfirmed"
		result.CleanupError = "ожидание остановлено; таймер роутера продолжает работу"
		return
	case <-finish:
	case <-wait.C:
	}
	o.emit("cleanup", "Проверка отката и оставшихся ресурсов по SSH", 98)
	cleanCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	c, close, err := reconnect(cleanCtx)
	if err == nil {
		defer close()
		result.Cleanup, err = o.rollbackWithRecovery(cleanCtx, c, cfg.Host, result.BackupDir)
	}
	if err != nil {
		result.Status = "cleanup_unconfirmed"
		result.CleanupError = err.Error()
		return
	}
	result.Status = "pilot_clean"
}

func (o *Orchestrator) rollbackWithRecovery(ctx context.Context, c pilotSSH, host, snapshot string) (*RollbackResult, error) {
	result, rollbackErr := o.rollback(ctx, c, host)
	if rollbackErr == nil || ctx.Err() != nil {
		return result, rollbackErr
	}
	p, err := probe.Inspect(ctx, c, host)
	if err != nil {
		return nil, errors.Join(rollbackErr, err)
	}
	if !p.PilotStatePresent && p.PilotNetworkState == "clear" {
		if err := checked(ctx, c, "повторная проверка отката", cleanCheck(p), nil); err == nil {
			o.emit("done", "Сетевые ресурсы пилота отсутствуют", 100)
			return &RollbackResult{Status: "rolled_back", Clean: true}, nil
		}
	}
	if snapshot == "" {
		return nil, rollbackErr
	}
	ev := p.PilotNetworkEvidence
	if ev.Rule != "clear" || ev.Firewall != "clear" || ev.Route != "matches_pilot" {
		return nil, rollbackErr
	}
	if err = backup.CheckRouteRecoveryBaseline(snapshot, p); err != nil {
		return nil, errors.Join(rollbackErr, err)
	}
	var ownership string
	if p.PilotStatePresent {
		marker, readErr := c.ReadFile(ctx, drivers.LeaseDir+"/owner.json", 4096)
		if readErr != nil {
			return nil, errors.Join(rollbackErr, readErr)
		}
		var r owner
		if json.Unmarshal(marker, &r) != nil ||
			(r.Base != p.PersistentDir && r.Base != drivers.TmpDir) {
			return nil, rollbackErr
		}
		disk, readErr := c.ReadFile(ctx, r.Base+"/owner.json", 4096)
		if readErr != nil || !bytes.Equal(marker, disk) {
			return nil, rollbackErr
		}
		ownership = ownedGuard(marker) + "[ \"$(cat " + script(r.Base, "owner.json") + ")\" = " + transport.ShellQuote(string(marker)) + " ]\n"
	} else {
		ownership = "for dir in " + drivers.LeaseDir + " " + drivers.TmpDir + " " + drivers.RuntimeDir + " " + drivers.PilotLogPath + " " + transport.ShellQuote(p.PersistentDir) +
			"; do [ ! -e \"$dir\" ] && [ ! -L \"$dir\" ] || exit 44; done\n"
	}
	o.emit("cleanup", "Удаление одного маршрута, подтверждённого снимком", 99)
	if err := checked(ctx, c, "зачистка оставшегося маршрута", repairRouteCommand(p.Firewall, ownership), nil); err != nil {
		return nil, err
	}
	return o.rollback(ctx, c, host)
}

func repairRouteCommand(fw probe.FirewallType, ownership string) string {
	firewallCheck := "fw=$(iptables-save)\nif printf '%s\\n' \"$fw\" | awk '/^\\*/ {mangle=($0==\"*mangle\")} /^:UNBLOCK[[:space:]]/ && mangle {found=1} END {exit !found}'; then exit 47; fi\n"
	if fw == probe.FirewallNftables {
		firewallCheck = "fw=$(nft list tables)\nif printf '%s\\n' \"$fw\" | grep -Fx 'table inet unblock' >/dev/null; then exit 47; fi\n"
	}
	return "set -eu\n" + ownership + firewallCheck + `rules=$(ip -4 rule show)
if printf '%s\n' "$rules" | grep -Eq '` + probe.PilotRuleCollision + `'; then exit 45; fi
if ! selected=$(ip -4 route show table 100 2>/dev/null); then
    routes=$(ip -4 route show table all)
    selected=$(printf '%s\n' "$routes" | grep -E '` + probe.PilotRouteCollision + `') || exit 46
fi
[ -n "$selected" ] && [ "$(printf '%s\n' "$selected" | wc -l)" -eq 1 ] || exit 46
printf '%s\n' "$selected" | grep -Eq '^local[[:space:]]+(default|0\.0\.0\.0/0)[[:space:]]+dev[[:space:]]+lo([[:space:]]|$)' || exit 46
if ! ip -4 route del local 0.0.0.0/0 dev lo table 100; then
    ip -4 route del local default dev lo table 100
fi
`
}
