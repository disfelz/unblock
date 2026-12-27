package orchestrator

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/disfelz/unblock/internal/artifacts"
	"github.com/disfelz/unblock/internal/backup"
	"github.com/disfelz/unblock/internal/clientcheck"
	"github.com/disfelz/unblock/internal/discovery"
	"github.com/disfelz/unblock/internal/drivers"
	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
)

const watchdogSeconds = 60

type HealthReport struct {
	ServiceRunning   bool              `json:"service_running"`
	DNSOK            *bool             `json:"dns_ok"`
	DirectHTTPSOK    *bool             `json:"direct_https_ok"`
	TunnelDNSOK      *bool             `json:"tunnel_dns_ok"`
	ProbeNotices     []string          `json:"probe_notices,omitempty"`
	FailureHints     []string          `json:"failure_hints,omitempty"`
	SanitizedLogTail string            `json:"sanitized_log_tail,omitempty"`
	TunnelHTTPSOK    *bool             `json:"tunnel_https_ok"`
	ProbeCodes       map[string]string `json:"probe_codes,omitempty"`
	RawDetails       string            `json:"raw_details"`
}

type ApplyResult struct {
	PilotIP         string                    `json:"pilot_ip"`
	Client          *clientcheck.Result       `json:"client_check,omitempty"`
	Cleanup         *RollbackResult           `json:"cleanup,omitempty"`
	CleanupError    string                    `json:"cleanup_error,omitempty"`
	Status          string                    `json:"status"`
	StorageStrategy artifacts.StorageStrategy `json:"storage_strategy"`
	RemoteDir       string                    `json:"remote_dir"`
	BackupDir       string                    `json:"backup_dir"`
	WatchdogSeconds int                       `json:"watchdog_seconds"`
	ExpiresAt       string                    `json:"expires_at"`
	Health          HealthReport              `json:"health"`
	Warnings        []string                  `json:"warnings,omitempty"`
}

type RollbackResult struct {
	Status    string `json:"status"`
	Clean     bool   `json:"clean"`
	RemoteDir string `json:"remote_dir,omitempty"`
}

type owner struct {
	Nonce    string                    `json:"nonce"`
	Base     string                    `json:"base"`
	Firewall string                    `json:"firewall"`
	Strategy artifacts.StorageStrategy `json:"strategy"`
	Pilot    string                    `json:"pilot"`
	Upstream string                    `json:"upstream"`
	Port     int                       `json:"port"`
}

type pilotSSH interface {
	backup.Source
	WriteOwnedFile(context.Context, string, []byte, string, func(int64, int64), string, []byte) error
}

func (o *Orchestrator) ApplyPilot(ctx context.Context, cfg transport.Config, req Request, skip bool) (*ApplyResult, error) {
	return o.ApplyPilotWithTrust(ctx, cfg, req, skip, nil)
}

func (o *Orchestrator) ApplyPilotWithTrust(ctx context.Context, cfg transport.Config, req Request, skip bool, trust *transport.HostKeyChange) (*ApplyResult, error) {
	if !req.Confirmed {
		return nil, errors.New("требуется подтверждение 60-секундного пилота и отката для выбранного клиента")
	}
	if skip {
		return nil, errors.New("пилот требует проверенный SHA-256 дистрибутива")
	}
	localIP, detectErr := discovery.DetectLocalClientIP(cfg.Host)
	if req.PilotIP == "" {
		if detectErr != nil {
			return nil, detectErr
		}
		req.PilotIP = localIP
	}
	req.checkClient = detectErr == nil && req.PilotIP == localIP
	o.emit("client_address", "Клиент пилота: "+req.PilotIP, 2)
	c, err := transport.AutoDial(ctx, cfg, trust)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	cfg.Fingerprint, cfg.LegacyRSA = c.Fingerprint, c.LegacyRSA
	req.fingerprint = cfg.Fingerprint
	reconnect := func(dialCtx context.Context) (pilotSSH, func(), error) {
		next, err := transport.Dial(dialCtx, cfg)
		if err != nil {
			return nil, nil, err
		}
		return next, func() { next.Close() }, nil
	}
	result, err := o.applyPilot(ctx, c, cfg.Host, req, reconnect)
	if err != nil || !req.WaitCleanup {
		return result, err
	}
	c.Close()
	o.monitorCleanup(ctx, cfg, result, reconnect, req.Finish)
	return result, nil
}

func (o *Orchestrator) applyPilot(ctx context.Context, c pilotSSH, host string, req Request, reconnect func(context.Context) (pilotSSH, func(), error)) (_ *ApplyResult, failed error) {
	o.emit("probe", "Чтение свежего паспорта роутера", 5)
	p, err := probe.Inspect(ctx, c, host)
	if err != nil {
		return nil, err
	}
	if blockers := pilotBlockers(p); len(blockers) > 0 {
		return nil, errors.New("пилот недоступен. " + strings.Join(blockers, "; "))
	}
	req.FetchBinary = true
	req.Profile.PilotLogging = true
	prep, err := o.prepare(ctx, p, req, false, false)
	if err != nil {
		return nil, err
	}
	plan := prep.Plan
	o.emit("preflight", "Проверка LAN-клиента и свободных сетевых ресурсов", 28)
	if err := checked(ctx, c, "предварительная проверка роутера", drivers.Preflight(plan, prep.network, p.PersistentDir), nil); err != nil {
		return nil, err
	}
	o.emit("backup", "Сохранение локального снимка", 33)
	local, err := backup.Create(ctx, o.backupRoot, c, p)
	if err != nil {
		return nil, fmt.Errorf("локальный бэкап: %w", err)
	}
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return nil, err
	}
	record := owner{hex.EncodeToString(token), plan.Directory, plan.Mechanism, plan.StorageStrategy, prep.network.Pilot.String(), prep.network.Upstream.String(), prep.network.Port}
	marker, _ := json.Marshal(record)
	// Recover even when the acknowledgement was lost after reserving the directory.
	defer func() {
		if failed == nil {
			return
		}
		cleanCtx, cancel := context.WithTimeout(context.Background(), 22*time.Second)
		defer cancel()
		cleanup := func(client pilotSSH) error { return cleanupOwned(cleanCtx, client, plan, marker) }
		cleanErr := cleanup(c)
		if cleanErr != nil && reconnect != nil {
			if client, close, err := reconnect(cleanCtx); err == nil {
				defer close()
				cleanErr = cleanup(client)
			}
		}
		if cleanErr != nil {
			failed = fmt.Errorf("%w; откат не подтверждён: %v", failed, cleanErr)
		}
	}()
	if err := checked(ctx, c, "резервирование пилотного каталога", reserve(plan.Directory), bytes.NewReader(marker)); err != nil {
		return nil, err
	}
	write := func(name string, data []byte, mode string, progress func(int64, int64)) error {
		if err := c.WriteOwnedFile(ctx, path.Join(plan.Directory, name), data, mode, progress, drivers.LeaseDir, marker); err != nil {
			return fmt.Errorf("загрузка %s: %w", name, err)
		}
		return nil
	}
	o.emit("upload", "Передача сценариев по SSH", 34)
	for _, name := range []string{"stop.sh", "rollback.sh", "rules-down.sh", "rules-up.sh", "check.sh", "start.sh", "verify.sh", "watchdog.sh"} {
		if err := write(name, []byte(plan.Files[name]), "0700", nil); err != nil {
			return nil, err
		}
	}
	mode := "0700"
	if plan.StorageStrategy == artifacts.PersistentGzip {
		mode = "0600"
	}
	o.emit("upload", "Передача движка по SSH", 35)
	last := 35
	if err := write(path.Base(plan.BinaryPath), prep.binary, mode, func(sent, total int64) {
		if total <= 0 {
			return
		}
		pct := 35 + int(sent*30/total)
		if pct != last {
			last = pct
			o.emit("upload", "Передача движка по SSH", pct)
		}
	}); err != nil {
		return nil, err
	}

	var baseline clientcheck.Measurement
	if req.checkClient {
		o.emit("client_baseline", "Базовая проверка DNS и HTTPS с этого ПК", 74)
		baseline = o.clientChecks.CheckBeforePilot(ctx)
	}
	o.emit("watchdog", "Запуск 60-секундного таймера", 78)
	armSession, closeArm, err := reconnect(ctx)
	if err != nil {
		return nil, fmt.Errorf("отдельное SSH-соединение для таймера: %w", err)
	}
	expires := time.Now().UTC().Add(watchdogSeconds * time.Second)
	watchdog := ownedCommand(marker, plan.Directory, "watchdog.sh")
	err = checked(ctx, armSession, "запуск таймера", watchdog+" arm", nil)
	closeArm()
	if err != nil {
		return nil, err
	}
	// Give the server time to tear down the closed connection before the
	// independent session checks the watchdog process.
	settle := time.NewTimer(time.Second)
	defer settle.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-settle.C:
	}
	if err := checked(ctx, c, "проверка таймера после закрытия SSH-соединения", watchdog+" confirm", nil); err != nil {
		return nil, err
	}
	o.emit("check", "Проверка конфигурации sing-box на роутере", 82)
	if err := c.WriteOwnedFile(ctx, drivers.LeaseDir+"/config.json", prep.config, "0600", nil, drivers.LeaseDir, marker); err != nil {
		return nil, fmt.Errorf("загрузка временной конфигурации: %w", err)
	}
	if err := checked(ctx, c, "sing-box check", ownedCommand(marker, plan.Directory, "check.sh"), nil); err != nil {
		return nil, err
	}
	o.emit("start", "Запуск пилота для выбранного клиента", 84)
	if err := checked(ctx, c, "пилотный запуск", script(plan.Directory, "start.sh")+" "+transport.ShellQuote(string(marker)), nil); err != nil {
		return nil, err
	}
	if req.fingerprint != "" {
		if err := o.savePilotReceipt(sshReceipt{Host: host, Fingerprint: req.fingerprint}, local); err != nil {
			return nil, errors.New("не удалось сохранить запись пилота для автоматического отката")
		}
	}
	o.emit("verify", "Проверка процесса, DNS и HTTPS", 90)
	verifyCtx, cancel := context.WithDeadline(ctx, expires.Add(-2*time.Second))
	defer cancel()
	res, err := c.Run(verifyCtx, script(plan.Directory, "verify.sh"), nil)
	if err != nil || res.ExitCode != 0 {
		return nil, errors.New("проверка пилота не завершилась")
	}
	health := healthReport(res.Stdout)
	annotateHealth(verifyCtx, c, &health)
	if !health.ServiceRunning {
		if o.onEvent != nil {
			o.onEvent(ProgressEvent{Stage: "verify", Message: "Служба остановилась", Percent: 90, FailureHints: health.FailureHints, SanitizedLogTail: health.SanitizedLogTail})
		}
		return nil, errors.New(strings.Join(health.FailureHints, "; "))
	}
	if time.Now().After(expires) {
		return nil, errors.New("таймер пилота истёк во время проверки")
	}
	result := &ApplyResult{Status: "pilot_active", PilotIP: req.PilotIP, StorageStrategy: plan.StorageStrategy, RemoteDir: plan.Directory, BackupDir: local, WatchdogSeconds: watchdogSeconds, ExpiresAt: expires.Format(time.RFC3339Nano), Health: health, Warnings: prep.Warnings}
	if req.checkClient {
		o.emit("client_check", "Проверка DNS, HTTPS и внешнего IPv4 с этого ПК", 94)
		check := o.clientChecks.CheckDuringPilot(verifyCtx, baseline)
		result.Client = &check
	} else {
		result.Warnings = append(result.Warnings, "Выбран другой LAN-клиент. Автоматическая проверка с этого ПК пропущена.")
	}
	if req.WaitCleanup {
		o.emit("active", "Проверки завершены. Ожидание автоотката", 96)
	} else {
		o.emit("done", "Пилот активен до автоматического отката", 100)
	}
	return result, nil
}

func pilotBlockers(p *probe.DevicePassport) []string {
	var blockers []string
	if !p.IsRoot {
		blockers = append(blockers, "SSH-сессия не имеет прав root")
	}
	if p.UserspaceArch == "unknown" {
		blockers = append(blockers, "не подтверждена ELF-архитектура userspace")
	}
	if p.PreferPolicyTUN() && !p.UseScopedPolicyTUN() {
		blockers = append(blockers, "нельзя ограничить TUN одним клиентом без ip и поддерживаемого firewall (iptables или nftables)")
	}
	if !p.HasTProxy && !p.HasTun {
		blockers = append(blockers, "не обнаружены TPROXY и TUN")
	}
	if !p.HasIP {
		blockers = append(blockers, "не найдена команда ip")
	}
	if !p.HasFlock {
		blockers = append(blockers, "не найдена команда flock для сериализации отката")
	}
	if p.PilotNetworkState == "present" {
		blockers = append(blockers, "найдены занятые сетевые ресурсы пилота")
	}
	if p.PilotStatePresent {
		blockers = append(blockers, "пилотные пути заняты. Проверьте владельца через rollback")
	}
	return blockers
}

func script(base, name string) string { return transport.ShellQuote(path.Join(base, name)) }
func ownedGuard(marker []byte) string {
	lease := drivers.LeaseDir
	return "exec 9< " + lease + "/lock\n" + transport.WaitForPilotLock + "trap 'flock -u 9 2>/dev/null || :' EXIT\n[ \"$(cat " + lease + "/owner.json)\" = " + transport.ShellQuote(string(marker)) + " ]\n"
}
func ownedCommand(marker []byte, base, name string) string {
	return "set -eu\n" + ownedGuard(marker) + script(base, name)
}
func reserve(base string) string {
	return fmt.Sprintf(`set -eu
umask 077
lease=%s
base=%s
mkdir -m 700 "$lease"
if ! mkdir -m 700 "$base"; then rmdir "$lease"; exit 1; fi
trap 'rm -f "$base/owner.json" "$lease/owner.json" "$lease/lock"; rmdir "$base" "$lease"' EXIT
: > "$lease/lock"
head -c 4097 > "$lease/owner.json"
[ "$(wc -c < "$lease/owner.json")" -gt 0 ] && [ "$(wc -c < "$lease/owner.json")" -le 4096 ]
cp "$lease/owner.json" "$base/owner.json"
trap - EXIT
`, drivers.LeaseDir, transport.ShellQuote(base))
}

func checked(ctx context.Context, c backup.Source, step, cmd string, input *bytes.Reader) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var res *transport.ExecResult
	var err error
	if input == nil {
		res, err = c.Run(ctx, cmd, nil)
	} else {
		res, err = c.Run(ctx, cmd, input)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", step, err)
	}
	if res.ExitCode != 0 {
		if step == "предварительная проверка роутера" {
			if res.ExitCode == 41 {
				return errors.New("пилот требует SSH-сессию с правами root")
			}
			if res.ExitCode == 42 {
				return errors.New("на роутере отсутствует одна из команд: ip, flock, cmp, head, readlink, mkfifo")
			}
			if res.ExitCode == 43 {
				return errors.New("таблица маршрутизации 100 уже имеет системный псевдоним")
			}
		}
		if step == "проверка завершения отката" && res.ExitCode == 44 {
			return errors.New("пилотные пути всё ещё заняты; каталоги без подтверждённого владельца не удалены")
		}
		if step == "запуск службы UNBLOCK" {
			if reason, ok := permanentStartFailures[res.ExitCode]; ok {
				return fmt.Errorf("%s: %s (код %d)", step, reason, res.ExitCode)
			}
		}
		return fmt.Errorf("%s: роутер вернул код %d", step, res.ExitCode)
	}
	return nil
}

var permanentStartFailures = map[int]string{
	61: "start.sh: отсутствует permanent.json",
	62: "start.sh: не удалось получить блокировку или очистить прежнее состояние",
	63: "start.sh: не прошёл check.sh (подготовка бинарника или проверка конфигурации sing-box)",
	64: "start.sh: процесс sing-box завершился во время запуска",
	65: "start.sh: путь /proc/<pid>/exe не совпал с путём sing-box за 10 секунд",
	66: "start.sh: rules-up.sh завершился без распознанного кода этапа",
	71: "rules-up.sh: обнаружен конфликт правила IPv4 или таблицы маршрутизации 100",
	72: "rules-up.sh: цепочка iptables UNBLOCK или таблица nftables inet unblock уже существует",
	73: "rules-up.sh: интерфейс unblock0 не появился за 10 секунд",
	74: "rules-up.sh: команда ip завершилась ошибкой при чтении или настройке IPv4-маршрутизации",
	75: "rules-up.sh: iptables не смог применить правила UNBLOCK",
	76: "rules-up.sh: nftables не смог применить правила UNBLOCK",
	77: "rules-up.sh: не удалось настроить набор ipset unblock",
	78: "rules-up.sh: не удалось установить конфигурацию или перезапустить dnsmasq",
}

func healthReport(out string) HealthReport {
	var h HealthReport
	for _, line := range strings.Split(out, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch key {
		case "router_epoch":
			// Retain the drift flag only. Do not copy timestamps into reports.
			epoch, err := strconv.ParseInt(value, 10, 64)
			if err == nil && epoch >= 0 && epoch < 1<<34 {
				if delta := time.Now().Unix() - epoch; delta > 600 || delta < -600 {
					h.ProbeNotices = append(h.ProbeNotices, "Время на роутере отличается от ПК больше чем на 10 минут. Проверьте часы обоих устройств и синхронизацию NTP.")
				}
			}
			continue
		case "direct_fallback_curl_code", "tunnel_fallback_curl_code", "direct_fallback_http_status", "tunnel_fallback_http_status", "dns_probe_code", "direct_curl_code", "tunnel_curl_code", "tunnel_http_proxy_code", "tunnel_dns_curl_code", "direct_http_status", "tunnel_http_status":
			n, err := strconv.Atoi(value)
			if strings.HasSuffix(key, "_http_status") {
				if err != nil || n < 100 || n > 599 {
					continue
				}
			} else if value != "unavailable" && (err != nil || n < 0 || n > 255 || strconv.Itoa(n) != value) {
				continue
			}
			if h.ProbeCodes == nil {
				h.ProbeCodes = map[string]string{}
			}
			h.ProbeCodes[key] = value
			h.RawDetails += key + "=" + value + "\n"
			continue
		}
		if value != "0" && value != "1" && value != "unknown" {
			continue
		}
		v := value == "1"
		var status *bool
		if value != "unknown" {
			status = &v
		}
		switch key {
		case "service_running":
			h.ServiceRunning = v
		case "dns_ok":
			h.DNSOK = status
		case "direct_https_ok":
			h.DirectHTTPSOK = status
		case "tunnel_dns_ok":
			h.TunnelDNSOK = status
		case "tunnel_https_ok":
			h.TunnelHTTPSOK = status
		default:
			continue
		}
		h.RawDetails += key + "=" + value + "\n"
	}
	httpsNotices(&h)
	return h
}

func cleanupOwned(ctx context.Context, c pilotSSH, plan drivers.Plan, marker []byte) error {
	current, err := c.ReadFile(ctx, drivers.LeaseDir+"/owner.json", 4096)
	if errors.Is(err, transport.ErrFileMissing) {
		return nil
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(marker, current) {
		return errors.New("запись владельца пилота изменилась; чужие файлы не удалены")
	}
	// Re-send the generated cleanup via stdin. This also handles partial uploads.
	return checked(ctx, c, "откат пилота", "sh -s -- "+transport.ShellQuote(string(marker)), bytes.NewReader([]byte(plan.Files["rollback.sh"])))
}

func (o *Orchestrator) Rollback(ctx context.Context, cfg transport.Config) (*RollbackResult, error) {
	c, err := transport.AutoDial(ctx, cfg, nil)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return o.rollbackWithRecovery(ctx, c, cfg.Host, o.readPilotReceipt(sshReceipt{Host: cfg.Host, Fingerprint: c.Fingerprint}))
}

func (o *Orchestrator) rollback(ctx context.Context, c pilotSSH, host string) (*RollbackResult, error) {
	p, err := probe.Inspect(ctx, c, host)
	if err != nil {
		return nil, err
	}
	d, err := o.registry.Resolve(p)
	if err != nil {
		return nil, err
	}
	marker, err := c.ReadFile(ctx, drivers.LeaseDir+"/owner.json", 4096)
	if err != nil && !errors.Is(err, transport.ErrFileMissing) {
		return nil, err
	}
	found := 0
	var disk []byte
	for _, base := range []string{p.PersistentDir, drivers.TmpDir} {
		m, readErr := c.ReadFile(ctx, base+"/owner.json", 4096)
		if errors.Is(readErr, transport.ErrFileMissing) {
			continue
		}
		if readErr != nil {
			return nil, readErr
		}
		disk = m
		found++
	}
	if found > 1 || (len(marker) > 0 && found > 0 && !bytes.Equal(marker, disk)) {
		return nil, errors.New("найдены несовпадающие записи владельца пилота")
	}
	base := ""
	if len(marker) == 0 && found == 1 {
		// A reboot clears /tmp. Recreate only the lease for a validated persistent
		// owner, after generating the exact same scoped rollback script below.
		marker = disk
	}
	if len(marker) > 0 {
		record, plan, err := rollbackPlan(marker, p, d.Name())
		if err != nil {
			return nil, err
		}
		base = record.Base
		if found == 1 && bytes.Equal(marker, disk) {
			recoverLease := "set -eu\numask 077\nif [ ! -e " + drivers.LeaseDir + " ]; then mkdir -m 700 " + drivers.LeaseDir + "; cp " + script(base, "owner.json") + " " + drivers.LeaseDir + "/owner.json; : > " + drivers.LeaseDir + "/lock; fi"
			if err := checked(ctx, c, "проверка владельца отката", recoverLease, nil); err != nil {
				return nil, err
			}
		}
		o.emit("rollback", "Снятие правил и удаление файлов пилота", 60)
		if err := cleanupOwned(ctx, c, plan, marker); err != nil {
			return nil, err
		}
	}
	if err := checked(ctx, c, "проверка завершения отката", cleanCheck(p), nil); err != nil {
		return nil, err
	}
	o.emit("done", "Сетевые ресурсы пилота отсутствуют", 100)
	return &RollbackResult{Status: "rolled_back", Clean: true, RemoteDir: base}, nil
}

func rollbackPlan(data []byte, p *probe.DevicePassport, driver string) (owner, drivers.Plan, error) {
	var r owner
	var empty drivers.Plan
	if err := json.Unmarshal(data, &r); err != nil {
		return r, empty, errors.New("неизвестный владелец пилотного каталога")
	}
	token, err := hex.DecodeString(r.Nonce)
	if err != nil || len(token) != 16 {
		return r, empty, errors.New("недопустимый владелец пилота")
	}
	if (r.Strategy == artifacts.TmpPilot && r.Base != drivers.TmpDir) ||
		((r.Strategy == artifacts.PersistentRaw || r.Strategy == artifacts.PersistentGzip) && r.Base != p.PersistentDir) {
		return r, empty, errors.New("пилотный каталог не соответствует паспорту")
	}
	if r.Strategy != artifacts.TmpPilot && r.Strategy != artifacts.PersistentRaw && r.Strategy != artifacts.PersistentGzip {
		return r, empty, errors.New("неизвестная стратегия пилота")
	}
	pilot, _ := netip.ParseAddr(r.Pilot)
	upstream, _ := netip.ParseAddr(r.Upstream)
	routerIP, _ := netip.ParseAddr(p.Host)
	copy := *p
	switch r.Firewall {
	case "tun_iptables":
		copy.HasTun = true
		copy.HasTProxy = false
		copy.HasIP = true
		copy.Firewall = probe.FirewallIptables
	case "tun_nftables":
		copy.HasTun = true
		copy.HasTProxy = false
		copy.HasIP = true
		copy.Firewall = probe.FirewallNftables
	case "tun":
		copy.HasTun = true
		copy.HasTProxy = false
	default:
		copy.HasTProxy = true
		copy.HasTun = false
		copy.Firewall = probe.FirewallType(r.Firewall)
	}
	plan, err := drivers.PilotPlan(driver, p.PersistentDir, &copy, drivers.Network{Pilot: pilot, Upstream: upstream, RouterIP: routerIP, Port: r.Port, LANInterface: p.LANInterface}, r.Strategy)
	return r, plan, err
}

func cleanCheck(p *probe.DevicePassport) string {
	fw := "iptables -w 2 -t mangle -S"
	needle := "^-N UNBLOCK$"
	if p.Firewall == probe.FirewallNftables {
		fw = "nft list tables"
		needle = "^table inet unblock$"
	}
	return fmt.Sprintf(`set -eu
[ ! -e %s ] && [ ! -L %s ] || exit 44
for dir in %s %s %s %s; do
    [ ! -e "$dir" ] && [ ! -L "$dir" ] || exit 44
done
rules=$(ip -4 rule show)
routes=$(ip -4 route show table all)
case "$rules" in *'11089:'*|*'lookup 100'*) exit 1 ;; esac
case "$routes" in *'table 100'*) exit 1 ;; esac
[ ! -e /sys/class/net/unblock0 ] || exit 1
fw=$(%s)
if printf '%%s\n' "$fw" | grep -Eq %s; then exit 1; fi
for proc in /proc/[0-9]*/exe; do
 bin=$(readlink "$proc" 2>/dev/null || :)
 case "$bin" in %s/sing-box*|%s/sing-box*|%s/sing-box*) exit 1 ;; esac
done
`, drivers.LeaseDir, drivers.LeaseDir, transport.ShellQuote(p.PersistentDir), drivers.TmpDir, drivers.RuntimeDir, drivers.PilotLogPath, fw, transport.ShellQuote(needle), transport.ShellQuote(p.PersistentDir), drivers.TmpDir, drivers.RuntimeDir)
}
