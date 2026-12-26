package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/disfelz/unblock/internal/artifacts"
	"github.com/disfelz/unblock/internal/backup"
	"github.com/disfelz/unblock/internal/compat"
	"github.com/disfelz/unblock/internal/discovery"
	"github.com/disfelz/unblock/internal/domains"
	"github.com/disfelz/unblock/internal/drivers"
	"github.com/disfelz/unblock/internal/engines"
	"github.com/disfelz/unblock/internal/engines/singbox"
	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
)

type InspectionResult struct {
	Passport       *probe.DevicePassport    `json:"passport,omitempty"`
	Compat         compat.Report            `json:"compat"`
	HostKeyChanged *transport.HostKeyChange `json:"host_key_changed,omitempty"`
}

type WizardRequest struct {
	Profile          engines.ConfigRequest `json:"profile"`
	PilotIP          string                `json:"pilot_ip,omitempty"`
	InstallPermanent bool                  `json:"install_permanent"`
	SkipPilot        bool                  `json:"skip_pilot,omitempty"`
	Finish           <-chan struct{}       `json:"-"`
}

type PermanentResult struct {
	Installed       bool                      `json:"installed"`
	RemoteDir       string                    `json:"remote_dir"`
	AutostartMode   string                    `json:"autostart_mode"`
	StorageStrategy artifacts.StorageStrategy `json:"storage_strategy"`
	Mechanism       string                    `json:"mechanism"`
	LANInterface    string                    `json:"lan_interface"`
	BackupDir       string                    `json:"backup_dir,omitempty"`
	Health          HealthReport              `json:"health"`
}

type WizardResult struct {
	Status         string                   `json:"status"` // installed_permanent | pilot_passed | pilot_failed | unsupported | host_key_changed
	Summary        string                   `json:"summary"`
	Passport       *probe.DevicePassport    `json:"passport,omitempty"`
	Compat         compat.Report            `json:"compat"`
	Pilot          *ApplyResult             `json:"pilot,omitempty"`
	Permanent      *PermanentResult         `json:"permanent,omitempty"`
	HostKeyChanged *transport.HostKeyChange `json:"host_key_changed,omitempty"`
}

type wizardSSH interface {
	pilotSSH
	WriteFile(context.Context, string, []byte, string, func(int64, int64)) error
}

type permanentMeta struct {
	InstalledAt    time.Time                 `json:"installed_at_utc"`
	Driver         string                    `json:"driver"`
	AutostartMode  string                    `json:"autostart_mode"`
	Mechanism      string                    `json:"mechanism"`
	LANInterface   string                    `json:"lan_interface"`
	Strategy       artifacts.StorageStrategy `json:"storage_strategy"`
	EngineVersion  string                    `json:"engine_version"`
	IpsetMode      bool                      `json:"ipset_mode,omitempty"`
	Mode           engines.RoutingMode       `json:"mode,omitempty"`
	Preset         string                    `json:"preset,omitempty"`
	Base           string                    `json:"base,omitempty"`
	DnsmasqConfDir string                    `json:"dnsmasq_conf_dir,omitempty"`
	DomainCount    int                       `json:"domain_count,omitempty"`
}

func (o *Orchestrator) InspectWithCompat(ctx context.Context, cfg transport.Config, trust *transport.HostKeyChange) (*InspectionResult, error) {
	if cfg.Host == "" {
		discoverCtx, stop := context.WithTimeout(ctx, 8*time.Second)
		cfg.Host = discovery.Recommended(discovery.DiscoverRouters(discoverCtx))
		stop()
		if cfg.Host == "" {
			return nil, errors.New("роутер с доступным SSH не найден. Проверьте подключение к LAN или укажите IPv4")
		}
	}
	if cfg.Port == 0 {
		cfg.Port = 22
	}
	if cfg.Username == "" {
		cfg.Username = "root"
	}
	o.emit("connect", "Подключение к роутеру по SSH...", 15)
	c, err := transport.AutoDial(ctx, cfg, trust)
	var changed *transport.ErrHostKeyChanged
	if errors.As(err, &changed) {
		return &InspectionResult{HostKeyChanged: &changed.HostKeyChange}, nil
	}
	if err != nil {
		return nil, err
	}
	defer c.Close()

	o.emit("probe", "Проверка модели, ядра, памяти и модулей роутера...", 55)
	p, err := probe.Inspect(ctx, c, cfg.Host)
	if err != nil {
		return nil, err
	}
	rep := o.EvaluateCompat(p)
	p.PreparationAvailable = rep.Supported
	p.PilotBlockers = rep.Blockers
	o.emit("done", rep.Summary, 100)
	return &InspectionResult{Passport: p, Compat: rep}, nil
}

func (o *Orchestrator) RunWizard(ctx context.Context, cfg transport.Config, req WizardRequest, trust *transport.HostKeyChange) (*WizardResult, error) {
	if cfg.Host == "" {
		discoverCtx, stop := context.WithTimeout(ctx, 8*time.Second)
		cfg.Host = discovery.Recommended(discovery.DiscoverRouters(discoverCtx))
		stop()
		if cfg.Host == "" {
			return nil, errors.New("роутер с доступным SSH не найден. Проверьте LAN или укажите IPv4")
		}
	}
	if cfg.Port == 0 {
		cfg.Port = 22
	}
	if cfg.Username == "" {
		cfg.Username = "root"
	}
	if req.Profile.Mode == "" {
		req.Profile.Mode = engines.ModeSelective
	}
	if req.Profile.Preset == "" && req.Profile.Mode == engines.ModeSelective {
		req.Profile.Preset = "ru-direct"
	}
	if req.Profile.Mode == engines.ModeSelective && req.Profile.Preset == "blocked-only" && len(req.Profile.DomainSuffixes) == 0 {
		store, err := domains.DefaultStore()
		if err != nil {
			return nil, err
		}
		req.Profile.DomainSuffixes, err = store.Load()
		if err != nil {
			return nil, err
		}
		if len(req.Profile.DomainSuffixes) == 0 {
			return nil, errors.New("список доменов пуст")
		}
	}

	inspect, err := o.InspectWithCompat(ctx, cfg, trust)
	if err != nil {
		return nil, err
	}
	if inspect.HostKeyChanged != nil {
		return &WizardResult{Status: "host_key_changed", Summary: "Для продолжения подтвердите ключ SSH", HostKeyChanged: inspect.HostKeyChanged}, nil
	}
	if !inspect.Compat.Supported || inspect.Passport.PermanentInstalled {
		reason := inspect.Compat.Summary
		if inspect.Passport != nil && inspect.Passport.PermanentInstalled {
			reason = "На роутере уже установлен UNBLOCK. Для смены сервера используйте диагностику. Для переустановки сохраните домены и прежний профиль, затем отдельно подтвердите удаление."
		}
		return &WizardResult{Status: "unsupported", Summary: reason, Passport: inspect.Passport, Compat: inspect.Compat}, nil
	}

	res := &WizardResult{
		Passport: inspect.Passport,
		Compat:   inspect.Compat,
	}

	if req.SkipPilot {
		return nil, errors.New("установка без пилота запрещена")
	}
	{
		pilotReq := Request{
			Profile:     req.Profile,
			PilotIP:     req.PilotIP,
			Confirmed:   true,
			WaitCleanup: true,
			Finish:      req.Finish,
		}
		pilotRes, err := o.ApplyPilotWithTrust(ctx, cfg, pilotReq, false, trust)
		if err != nil {
			return nil, err
		}
		res.Pilot = pilotRes

		requireEgressChange := !(req.Profile.Mode == engines.ModeSelective && req.Profile.Preset == "blocked-only")
		clientOK := pilotRes.Client == nil || (pilotRes.Client.During.DNSOK &&
			pilotRes.Client.During.HTTPSOK &&
			(!requireEgressChange || (pilotRes.Client.EgressChanged != nil && *pilotRes.Client.EgressChanged)))

		pilotOK := pilotRes.Health.ServiceRunning && pilotRes.Health.DNSOK != nil && *pilotRes.Health.DNSOK &&
			pilotRes.Health.DirectHTTPSOK != nil && *pilotRes.Health.DirectHTTPSOK &&
			pilotRes.Health.TunnelHTTPSOK != nil && *pilotRes.Health.TunnelHTTPSOK &&
			pilotRes.Cleanup != nil && pilotRes.Cleanup.Clean &&
			clientOK

		if !pilotOK {
			res.Status = "pilot_failed"
			if pilotRes.Cleanup == nil || !pilotRes.Cleanup.Clean {
				res.Summary = "Откат теста не подтверждён. Дождитесь таймера и проверьте состояние по SSH. Установка отменена."
			} else if !clientOK {
				res.Summary = "Трафик с этого ПК не подтвердил смену внешнего IP или доступ к сайтам. Проверьте локальный VPN. Установка отменена."
			} else {
				res.Summary = "Тест выявил проблему. Очистка временных правил подтверждена. Установка отменена."
			}
			return res, nil
		}
		if !req.InstallPermanent || !inspect.Compat.CanPersist {
			res.Status = "pilot_passed"
			if !inspect.Compat.CanPersist && req.InstallPermanent {
				res.Summary = "Тест 60с прошёл успешно, но для постоянной установки не хватает места в постоянном разделе"
			} else {
				res.Summary = "Во время теста работал контрольный HTTPS через туннель. Очистка временных правил подтверждена."
			}
			return res, nil
		}
	}

	o.emit("install", "Постоянная настройка обхода на всю домашнюю сеть...", 85)
	c, err := transport.AutoDial(ctx, cfg, trust)
	if err != nil {
		return nil, err
	}
	defer c.Close()

	perm, err := o.installPermanent(ctx, c, cfg.Host, req.Profile)
	if err != nil {
		return nil, err
	}
	res.Permanent = perm
	res.Status = "installed_permanent"
	res.Summary = fmt.Sprintf("Готово: обход настроен навсегда (%s · %s · автозапуск %s)", perm.Mechanism, perm.LANInterface, perm.AutostartMode)
	o.emit("done", res.Summary, 100)
	return res, nil
}

func (o *Orchestrator) installPermanent(ctx context.Context, c wizardSSH, host string, profile engines.ConfigRequest) (*PermanentResult, error) {
	p, err := probe.Inspect(ctx, c, host)
	if err != nil {
		return nil, err
	}
	if p.PermanentInstalled {
		return nil, errors.New("обнаружена действующая установка. Выполните проверку повторно")
	}
	if p.PreferPolicyTUN() && !p.UseScopedPolicyTUN() {
		return nil, errors.New("невозможно ограничить маршрутизацию TUN правилами роутера")
	}
	d, err := o.registry.Resolve(p)
	if err != nil {
		return nil, err
	}
	if !d.SupportsPermanent(p) {
		return nil, errors.New("драйвер этой прошивки не поддерживает постоянный автозапуск")
	}
	if resolver, ok := o.engine.(interface {
		ResolveUpstream(context.Context, *engines.ConfigRequest) error
	}); ok {
		if err := resolver.ResolveUpstream(ctx, &profile); err != nil {
			return nil, err
		}
	}
	upstream, err := o.upstream(profile)
	if err != nil {
		return nil, err
	}
	port := profile.TProxyPort
	if port == 0 {
		port = 7893
	}
	profile.PilotLogging = false
	profile.UseIpset = profile.Mode == engines.ModeSelective && profile.Preset == "blocked-only" && p.SupportsIpsetSelective()
	blockedOnly := profile.Mode == engines.ModeSelective && profile.Preset == "blocked-only"
	if blockedOnly {
		profile.DomainSuffixes, err = singbox.NormalizeDomainSuffixes(profile.DomainSuffixes)
		if err != nil {
			return nil, err
		}
	}
	cfgJSON, err := o.engine.GenerateConfig(p, profile)
	if err != nil {
		return nil, err
	}
	engine, err := artifacts.Load()
	if err != nil {
		return nil, err
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return nil, err
	}
	bin, err := o.fetch(ctx, filepath.Join(cache, "UNBLOCK", "cache"), p.UserspaceArch, false)
	if err != nil {
		return nil, err
	}
	placement, err := engine.Place(p, bin)
	if err != nil {
		return nil, err
	}
	if placement.Strategy == artifacts.TmpPilot {
		return nil, errors.New("недостаточно места в постоянном разделе для постоянной установки")
	}
	routerIP, _ := netip.ParseAddr(p.Host)
	netCfg := drivers.Network{
		Upstream:     upstream,
		RouterIP:     routerIP,
		Port:         port,
		LANInterface: p.LANInterface,
		WholeLAN:     true,
	}
	if profile.UseIpset {
		netCfg.UseIpset = true
		netCfg.DnsmasqConfDir = p.DnsmasqConfDir
		netCfg.Domains = profile.DomainSuffixes
		netCfg.StaticCIDRs = singbox.ExtraAppCIDRs(profile.DomainSuffixes)
	}
	plan, err := d.PermanentPlan(p, netCfg, placement.Strategy)
	if err != nil {
		return nil, err
	}
	domainCount := 0
	if blockedOnly {
		domainCount = len(profile.DomainSuffixes)
		plan.Files["domains.txt"] = strings.Join(profile.DomainSuffixes, "\n") + "\n"
	}

	snapDir, err := backup.Create(ctx, o.backupRoot, c, p)
	if err != nil {
		return nil, fmt.Errorf("локальный бэкап перед постоянной установкой: %w", err)
	}

	metaBytes, err := json.MarshalIndent(permanentMeta{
		InstalledAt:    time.Now().UTC(),
		Driver:         plan.Driver,
		AutostartMode:  plan.AutostartMode,
		Mechanism:      plan.Mechanism,
		LANInterface:   plan.LANInterface,
		Strategy:       plan.StorageStrategy,
		EngineVersion:  engine.Version,
		IpsetMode:      profile.UseIpset,
		Mode:           profile.Mode,
		Preset:         profile.Preset,
		Base:           plan.Directory,
		DnsmasqConfDir: netCfg.DnsmasqConfDir,
		DomainCount:    domainCount,
	}, "", "  ")
	if err != nil {
		return nil, err
	}

	// Exclusive creation prevents an existing or concurrently installed directory
	// from becoming the target of an upload or rollback.
	if err := checked(ctx, c, "создание отдельного каталога установки", "mkdir -m 700 "+transport.ShellQuote(plan.Directory), nil); err != nil {
		return nil, errors.New("каталог установки уже занят или недоступен. Проверьте состояние по SSH")
	}
	activationStarted := false
	rollbackOnFail := func(cause error) error {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		body := plan.Files["uninstall.sh"]
		if !activationStarted {
			body = "set -eu\nBASE=" + transport.ShellQuote(plan.Directory) + "\n" + drivers.RemoveInstallationFiles
		}
		res, err := c.Run(cleanCtx, "sh -s", strings.NewReader(body))
		if err != nil {
			return errors.Join(cause, errors.New("связь прервана, результат отката неизвестен. Проверьте роутер по SSH"))
		}
		if res.ExitCode != 0 {
			return errors.Join(cause, fmt.Errorf("откат постоянной установки завершился с кодом %d", res.ExitCode))
		}
		return cause
	}

	for _, name := range []string{"stop.sh", "rules-down.sh", "rules-up.sh", "check.sh", "start.sh", "verify.sh", "enable-autostart.sh", "uninstall.sh"} {
		body, ok := plan.Files[name]
		if !ok {
			continue
		}
		if err := c.WriteFile(ctx, path.Join(plan.Directory, name), []byte(body), "0700", nil); err != nil {
			return nil, rollbackOnFail(fmt.Errorf("загрузка %s: %w", name, err))
		}
	}
	for _, name := range []string{"dnsmasq-unblock.conf", "ipset-static.restore", "domains.txt"} {
		if body, ok := plan.Files[name]; ok {
			if err := c.WriteFile(ctx, path.Join(plan.Directory, name), []byte(body), "0600", nil); err != nil {
				return nil, rollbackOnFail(fmt.Errorf("загрузка %s: %w", name, err))
			}
		}
	}
	binMode := "0700"
	if plan.StorageStrategy == artifacts.PersistentGzip {
		binMode = "0600"
	}
	if err := c.WriteFile(ctx, plan.BinaryPath, placement.Data, binMode, nil); err != nil {
		return nil, rollbackOnFail(fmt.Errorf("загрузка движка: %w", err))
	}
	if err := c.WriteFile(ctx, path.Join(plan.Directory, "config.json"), cfgJSON, "0600", nil); err != nil {
		return nil, rollbackOnFail(fmt.Errorf("загрузка config.json: %w", err))
	}
	if err := c.WriteFile(ctx, path.Join(plan.Directory, "permanent.json"), metaBytes, "0600", nil); err != nil {
		return nil, rollbackOnFail(fmt.Errorf("загрузка permanent.json: %w", err))
	}

	if err := checked(ctx, c, "проверка конфигурации sing-box", script(plan.Directory, "check.sh"), nil); err != nil {
		return nil, rollbackOnFail(err)
	}
	activationStarted = true
	if err := checked(ctx, c, "настройка автозапуска", script(plan.Directory, "enable-autostart.sh"), nil); err != nil {
		return nil, rollbackOnFail(err)
	}
	if err := checked(ctx, c, "запуск службы UNBLOCK", script(plan.Directory, "start.sh"), nil); err != nil {
		return nil, rollbackOnFail(err)
	}
	if plan.AutostartMode == "openwrt_procd" {
		if err := checked(ctx, c, "запуск наблюдения procd", "/etc/init.d/unblock start", nil); err != nil {
			return nil, rollbackOnFail(err)
		}
	}

	res, err := c.Run(ctx, script(plan.Directory, "verify.sh"), nil)
	if err != nil || res.ExitCode != 0 {
		return nil, rollbackOnFail(errors.New("проверка после постоянной установки не завершилась"))
	}
	health := healthReport(res.Stdout)
	annotateHealth(ctx, c, &health)
	if !healthyHTTPS(health) || health.DNSOK == nil || !*health.DNSOK {
		return nil, rollbackOnFail(errors.New("постоянная установка не прошла проверку сети"))
	}

	return &PermanentResult{
		Installed:       true,
		RemoteDir:       plan.Directory,
		AutostartMode:   plan.AutostartMode,
		StorageStrategy: plan.StorageStrategy,
		Mechanism:       plan.Mechanism,
		LANInterface:    plan.LANInterface,
		BackupDir:       snapDir,
		Health:          health,
	}, nil
}

func (o *Orchestrator) UninstallPermanent(ctx context.Context, cfg transport.Config, trust *transport.HostKeyChange) (*RollbackResult, error) {
	if cfg.Host == "" {
		discoverCtx, stop := context.WithTimeout(ctx, 8*time.Second)
		cfg.Host = discovery.Recommended(discovery.DiscoverRouters(discoverCtx))
		stop()
		if cfg.Host == "" {
			return nil, errors.New("роутер с доступным SSH не найден")
		}
	}
	if cfg.Port == 0 {
		cfg.Port = 22
	}
	if cfg.Username == "" {
		cfg.Username = "root"
	}
	o.emit("connect", "Подключение к роутеру для удаления UNBLOCK...", 20)
	c, err := transport.AutoDial(ctx, cfg, trust)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return o.uninstallPermanent(ctx, c, cfg.Host)
}

func (o *Orchestrator) uninstallPermanent(ctx context.Context, c pilotSSH, host string) (*RollbackResult, error) {
	o.emit("rollback", "Остановка службы, снятие автозапуска и очистка правил...", 60)
	p, err := probe.Inspect(ctx, c, host)
	if err != nil {
		return nil, err
	}
	if !p.IsRoot {
		return nil, errors.New("для удаления требуется root")
	}
	_, readErr := c.ReadFile(ctx, path.Join(p.PersistentDir, "permanent.json"), 64<<10)
	if errors.Is(readErr, transport.ErrFileMissing) && (p.PilotStatePresent || p.PilotNetworkState == "present") {
		return nil, errors.New("обнаружены следы теста. Проверьте состояние и отдельно выполните откат пилота")
	}
	if readErr == nil {
		inst, err := readInstall(ctx, c, p)
		if err != nil {
			return nil, err
		}
		d, err := o.registry.Resolve(p)
		if err != nil || inst.meta.Driver != d.Name() || inst.meta.AutostartMode != d.AutostartMode(p) || inst.meta.EngineVersion == "" {
			return nil, errors.New("не удалось подтвердить принадлежность установки этому драйверу")
		}
		// Older uninstall scripts could delete the entire directory. Refuse unknown
		// entries (including interrupted transactions) even for those versions.
		cmd := "set -eu\nBASE=" + transport.ShellQuote(inst.base) + "\n" + drivers.UninstallGuard + "\nexec " + script(inst.base, "uninstall.sh")
		if err := checked(ctx, c, "удаление постоянной установки", cmd, nil); err != nil {
			return nil, fmt.Errorf("удаление не подтверждено. Проверьте каталог и состояние роутера: %w", err)
		}
	} else if !errors.Is(readErr, transport.ErrFileMissing) || p.PermanentInstalled {
		return nil, errors.New("не удалось подтвердить расположение постоянной установки")
	}
	if err := checked(ctx, c, "проверка полной очистки", cleanCheck(p), nil); err != nil {
		return nil, err
	}
	o.emit("done", "UNBLOCK полностью удалён с роутера", 100)
	return &RollbackResult{Status: "uninstalled", Clean: true, RemoteDir: p.PersistentDir}, nil
}
