package orchestrator

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"

	"github.com/disfelz/unblock/internal/artifacts"
	"github.com/disfelz/unblock/internal/clientcheck"
	"github.com/disfelz/unblock/internal/compat"
	"github.com/disfelz/unblock/internal/discovery"
	"github.com/disfelz/unblock/internal/drivers"
	"github.com/disfelz/unblock/internal/engines"
	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
)

type ProgressEvent struct {
	Stage            string   `json:"stage"`
	Message          string   `json:"message"`
	Percent          int      `json:"percent"`
	FailureHints     []string `json:"failure_hints,omitempty"`
	SanitizedLogTail string   `json:"sanitized_log_tail,omitempty"`
}

type Preparation struct {
	Plan          drivers.Plan `json:"plan"`
	EngineVersion string       `json:"engine_version"`
	BinaryBytes   int          `json:"binary_bytes,omitempty"`
	ConfigBytes   int          `json:"config_bytes"`
	Status        string       `json:"status"`
	Warnings      []string     `json:"warnings,omitempty"`
	config        []byte
	binary        []byte
	network       drivers.Network
}

type Request struct {
	Finish      <-chan struct{}       `json:"-"`
	Profile     engines.ConfigRequest `json:"profile"`
	PilotIP     string                `json:"pilot_ip"`
	FetchBinary bool                  `json:"fetch_binary"`
	WaitCleanup bool                  `json:"wait_cleanup"`
	checkClient bool
	fingerprint string
	Confirmed   bool `json:"confirmed"`
}

type Orchestrator struct {
	registry     *drivers.Registry
	engine       engines.Engine
	upstream     func(engines.ConfigRequest) (netip.Addr, error)
	onEvent      func(ProgressEvent)
	fetch        func(context.Context, string, string, bool) ([]byte, error)
	backupRoot   string
	clientChecks clientDiagnostics
}

func New(reg *drivers.Registry, eng engines.Engine, upstream func(engines.ConfigRequest) (netip.Addr, error), onEvent func(ProgressEvent)) *Orchestrator {
	return &Orchestrator{registry: reg, engine: eng, upstream: upstream, onEvent: onEvent, fetch: artifacts.Fetch, clientChecks: clientcheck.New()}
}

func (o *Orchestrator) emit(stage, msg string, pct int) {
	if o.onEvent != nil {
		o.onEvent(ProgressEvent{Stage: stage, Message: msg, Percent: pct})
	}
}

func (o *Orchestrator) Probe(ctx context.Context, cfg transport.Config) (*probe.DevicePassport, error) {
	o.emit("connect", "Проверка ключа и вход по SSH", 15)
	c, err := transport.AutoDial(ctx, cfg, nil)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	o.emit("probe", "Чтение паспорта устройства", 60)
	p, err := probe.Inspect(ctx, c, cfg.Host)
	if err == nil {
		_, driverErr := o.registry.Resolve(p)
		engine, manifestErr := artifacts.Load()
		_, archOK := engine.Artifacts[p.UserspaceArch]
		firewallOK := (p.Firewall == probe.FirewallIptables) || (p.OSType == probe.OSOpenWrt && p.Firewall == probe.FirewallNftables)
		p.PreparationAvailable = driverErr == nil && manifestErr == nil && archOK && ((p.HasTProxy && firewallOK) || p.UseScopedPolicyTUN())
		p.PilotBlockers = pilotBlockers(p)
		o.emit("done", "Паспорт получен", 100)
	}
	return p, err
}

func (o *Orchestrator) Prepare(ctx context.Context, p *probe.DevicePassport, req Request, skip bool) (*Preparation, error) {
	return o.prepare(ctx, p, req, skip, true)
}
func (o *Orchestrator) prepare(ctx context.Context, p *probe.DevicePassport, req Request, skip, local bool) (*Preparation, error) {
	o.emit("compatibility", "Проверка прошивки и доступных модулей", 10)
	d, err := o.registry.Resolve(p)
	if err != nil {
		return nil, err
	}
	if p.UserspaceArch == "unknown" {
		return nil, errors.New("архитектура userspace не подтверждена")
	}
	if p.PreferPolicyTUN() && !p.UseScopedPolicyTUN() {
		return nil, errors.New("невозможно ограничить TUN одним LAN-клиентом без ip и поддерживаемого firewall")
	}
	if req.PilotIP == "" {
		req.PilotIP, err = discovery.DetectLocalClientIP(p.Host)
		if err != nil {
			return nil, err
		}
	}
	port := req.Profile.TProxyPort
	if port == 0 {
		port = 7893
	}
	if resolver, ok := o.engine.(interface {
		ResolveUpstream(context.Context, *engines.ConfigRequest) error
	}); ok {
		if err := resolver.ResolveUpstream(ctx, &req.Profile); err != nil {
			return nil, err
		}
	}
	upstream, err := o.upstream(req.Profile)
	if err != nil {
		return nil, err
	}
	pilot, err := netip.ParseAddr(req.PilotIP)
	if err != nil {
		return nil, errors.New("укажите IPv4 пилотного LAN-устройства")
	}
	if pilot.String() == p.Host {
		return nil, errors.New("адрес пилотного клиента совпадает с адресом роутера")
	}
	routerIP, _ := netip.ParseAddr(p.Host)
	network := drivers.Network{Upstream: upstream, Pilot: pilot, RouterIP: routerIP, Port: port, LANInterface: p.LANInterface}
	plan, err := d.Plan(p, network)
	if err != nil {
		return nil, err
	}
	o.emit("config", "Сборка конфигурации sing-box в памяти", 17)
	config, err := o.engine.GenerateConfig(p, req.Profile)
	if err != nil {
		return nil, err
	}
	engine, err := artifacts.Load()
	if err != nil {
		return nil, err
	}
	if _, ok := engine.Artifacts[p.UserspaceArch]; !ok {
		return nil, errors.New("для userspace нет закреплённого бинарника")
	}
	result := &Preparation{Plan: plan, ConfigBytes: len(config), EngineVersion: engine.Version, Status: "prepared", config: config, network: network}
	if req.FetchBinary {
		cache, err := os.UserCacheDir()
		if err != nil {
			return nil, err
		}
		o.emit("download", "Загрузка или проверка кэша sing-box на ПК", 22)
		bin, err := o.fetch(ctx, filepath.Join(cache, "UNBLOCK", "cache"), p.UserspaceArch, skip)
		if err != nil {
			return nil, err
		}
		placement, err := engine.Place(p, bin)
		if err != nil {
			return nil, err
		}
		plan, err = drivers.PilotPlan(plan.Driver, plan.Directory, p, network, placement.Strategy)
		if err != nil {
			return nil, err
		}
		result.Plan = plan
		result.binary = placement.Data
		result.BinaryBytes = len(placement.Data)
		if placement.Warning != "" {
			result.Warnings = append(result.Warnings, placement.Warning)
		}
	}
	if local {
		o.emit("done", "Локальный план подготовлен", 100)
	}
	return result, nil
}

// EvaluateCompat runs the full hardware/OS/kernel/storage/network compatibility check.
func (o *Orchestrator) EvaluateCompat(p *probe.DevicePassport) compat.Report {
	driverName := ""
	supportsPermanent := false
	if d, err := o.registry.Resolve(p); err == nil {
		driverName = d.Name()
		supportsPermanent = d.SupportsPermanent(p)
	}
	manifest, _ := artifacts.Load()
	return compat.Evaluate(p, driverName, supportsPermanent, manifest)
}
