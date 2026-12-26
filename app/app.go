package app

import (
	"context"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/disfelz/unblock/internal/discovery"
	"github.com/disfelz/unblock/internal/domains"
	"github.com/disfelz/unblock/internal/drivers/all"
	"github.com/disfelz/unblock/internal/engines"
	"github.com/disfelz/unblock/internal/engines/singbox"
	"github.com/disfelz/unblock/internal/orchestrator"
	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

type App struct {
	ctx         context.Context
	orch        *orchestrator.Orchestrator
	domainStore *domains.Store
	mu          sync.Mutex
	cancel      context.CancelFunc
	passport    *probe.DevicePassport
	occupied    bool
	updates     updateState
	library     *repository
	finish      chan struct{}
}

func New() (*App, func(context.Context)) {
	a := &App{}
	return a, func(ctx context.Context) {
		a.ctx = ctx
		if store, err := domains.DefaultStore(); err == nil {
			a.domainStore = store
		}
		a.orch = orchestrator.New(all.DefaultRegistry(), singbox.New(), singbox.Upstream, func(ev orchestrator.ProgressEvent) {
			runtime.EventsEmit(ctx, "unblock:progress", ev)
		})
	}
}

func (a *App) store() (*domains.Store, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.domainStore != nil {
		return a.domainStore, nil
	}
	store, err := domains.DefaultStore()
	if err != nil {
		return nil, err
	}
	a.domainStore = store
	return store, nil
}

func (a *App) GetDomains() ([]string, error) {
	store, err := a.store()
	if err != nil {
		return nil, err
	}
	return store.Load()
}

func (a *App) AddDomains(raw string) (*domains.UpdateResult, error) {
	if !a.reserveUpdate() {
		return nil, errBusy
	}
	defer a.releaseUpdate()
	store, err := a.store()
	if err != nil {
		return nil, err
	}
	res, err := store.Add(raw)
	if err != nil {
		return nil, err
	}
	return &res, nil
}

func (a *App) ReplaceDomains(raw string) (*domains.UpdateResult, error) {
	if !a.reserveUpdate() {
		return nil, errBusy
	}
	defer a.releaseUpdate()
	store, err := a.store()
	if err != nil {
		return nil, err
	}
	res, err := store.Replace(raw)
	if err != nil {
		return nil, err
	}
	return &res, nil
}

func (a *App) RemoveDomain(domain string) ([]string, error) {
	if !a.reserveUpdate() {
		return nil, errBusy
	}
	defer a.releaseUpdate()
	store, err := a.store()
	if err != nil {
		return nil, err
	}
	return store.Remove(domain)
}

func (a *App) ResetDomains() ([]string, error) {
	if !a.reserveUpdate() {
		return nil, errBusy
	}
	defer a.releaseUpdate()
	store, err := a.store()
	if err != nil {
		return nil, err
	}
	return store.ResetDefault()
}

func (a *App) ImportDomainsFile(replace bool) (*domains.UpdateResult, error) {
	if !a.reserveUpdate() {
		return nil, errBusy
	}
	defer a.releaseUpdate()
	store, err := a.store()
	if err != nil {
		return nil, err
	}
	title := "Добавить домены из файла (.txt)"
	if replace {
		title = "Заменить список доменов из файла (.txt)"
	}
	selected, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{
		Title: title,
		Filters: []runtime.FileFilter{
			{DisplayName: "Списки доменов (*.txt)", Pattern: "*.txt"},
			{DisplayName: "Все файлы (*.*)", Pattern: "*.*"},
		},
	})
	if err != nil {
		return nil, err
	}
	if selected == "" {
		current, _ := store.Load()
		return &domains.UpdateResult{Domains: current, Total: len(current), Cancelled: true}, nil
	}
	res, err := store.ImportFile(selected, replace)
	if err != nil {
		return nil, err
	}
	return &res, nil
}

func (a *App) Cancel() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cancel != nil {
		a.cancel()
	}
}

func (a *App) LocalGateway() string {
	ctx, cancel := context.WithTimeout(a.ctx, 5*time.Second)
	defer cancel()
	return discovery.LocalGateway(ctx)
}

func (a *App) DetectLocalClientIP(host string) (string, error) {
	return discovery.DetectLocalClientIP(host)
}

func (a *App) Discover() []discovery.Candidate {
	if os.Getenv("UNBLOCK_DISABLE_DISCOVERY") == "1" {
		return []discovery.Candidate{}
	}
	ctx, done := context.WithTimeout(a.ctx, 8*time.Second)
	defer done()
	return discovery.DiscoverRouters(ctx)
}

func (a *App) ProbeRouter(cfg transport.Config) (*probe.DevicePassport, error) {
	ctx, resolved, done, err := a.beginConnection(cfg, 20*time.Second)
	if err != nil {
		return nil, err
	}
	defer done()
	cfg = resolved
	a.mu.Lock()
	a.passport = nil
	a.mu.Unlock()
	p, err := a.orch.Probe(ctx, cfg)
	a.mu.Lock()
	if ctx.Err() == nil && err == nil {
		a.passport = p
	}
	a.mu.Unlock()
	return p, err
}

func (a *App) PrepareSetup(req orchestrator.Request) (*orchestrator.Preparation, error) {
	ctx, done, err := a.begin(2 * time.Minute)
	if err != nil {
		return nil, err
	}
	defer done()
	a.mu.Lock()
	p := a.passport
	a.mu.Unlock()
	return a.orch.Prepare(ctx, p, req, false)
}

func (a *App) ApplySetup(cfg transport.Config, req orchestrator.Request) (*orchestrator.ApplyResult, error) {
	ctx, resolved, done, err := a.beginConnection(cfg, 5*time.Minute)
	if err != nil {
		return nil, err
	}
	defer done()
	cfg = resolved
	req.WaitCleanup = true
	return a.orch.ApplyPilot(ctx, cfg, req, false)
}

func (a *App) RollbackRouter(cfg transport.Config) (*orchestrator.RollbackResult, error) {
	ctx, resolved, done, err := a.beginConnection(cfg, 45*time.Second)
	if err != nil {
		return nil, err
	}
	defer done()
	cfg = resolved
	return a.orch.Rollback(ctx, cfg)
}

func (a *App) UninstallRouter(cfg transport.Config, trust *transport.HostKeyChange) (*orchestrator.RollbackResult, error) {
	ctx, resolved, done, err := a.beginConnection(cfg, 60*time.Second)
	if err != nil {
		return nil, err
	}
	defer done()
	cfg = resolved
	return a.orch.UninstallPermanent(ctx, cfg, trust)
}

type ConnectRequest = transport.Config

type UpdateDomainsRequest struct {
	Connection      ConnectRequest `json:"connection"`
	Domains         []string       `json:"domains"`
	ExpectedDomains []string       `json:"expected_domains"`
}

func (a *App) LoadInstalledDomains(req ConnectRequest) ([]string, error) {
	ctx, resolved, done, err := a.beginConnection(req, 35*time.Second)
	if err != nil {
		return nil, err
	}
	defer done()
	req = resolved
	return a.orch.ReadInstalledDomains(ctx, req)
}

func (a *App) UpdateRouterDomains(req UpdateDomainsRequest) (*orchestrator.UpdateDomainsResult, error) {
	ctx, resolved, done, err := a.beginConnection(req.Connection, 2*time.Minute)
	if err != nil {
		return nil, err
	}
	defer done()
	req.Connection = resolved
	return a.orch.UpdateDomainsChecked(ctx, req.Connection, req.Domains, req.ExpectedDomains)
}

func (a *App) DefaultDomainPreset() []string { return domains.DefaultList() }

type OptionalOverrides struct {
	RouterID         string                   `json:"router_id"`
	ProfileID        string                   `json:"profile_id"`
	Host             string                   `json:"host"`
	Port             int                      `json:"port"`
	Username         string                   `json:"username"`
	Mode             engines.RoutingMode      `json:"mode"`
	Preset           string                   `json:"preset"`
	Domains          []string                 `json:"domains,omitempty"`
	PilotIP          string                   `json:"pilot_ip"`
	UpstreamIP       string                   `json:"upstream_ip"`
	WireGuard        bool                     `json:"wireguard"`
	InstallPermanent bool                     `json:"install_permanent"`
	Fingerprint      string                   `json:"fingerprint"`
	LegacyRSA        bool                     `json:"legacy_rsa"`
	Trust            *transport.HostKeyChange `json:"trust,omitempty"`
}

type AutoSetupResult struct {
	Pilot          *orchestrator.ApplyResult `json:"pilot,omitempty"`
	HostKeyChanged *transport.HostKeyChange  `json:"host_key_changed,omitempty"`
}

func (a *App) RunWizard(password, proxyURI string, opts OptionalOverrides) (*orchestrator.WizardResult, error) {
	cfg := transport.Config{RouterID: opts.RouterID,
		Host:        opts.Host,
		Port:        opts.Port,
		Username:    opts.Username,
		Password:    password,
		Fingerprint: opts.Fingerprint,
		LegacyRSA:   opts.LegacyRSA,
	}
	ctx, cfg, done, err := a.beginConnection(cfg, 6*time.Minute)
	if err != nil {
		return nil, err
	}
	defer done()
	if opts.ProfileID != "" {
		proxyURI, err = a.profileRaw(opts.ProfileID)
		if err != nil {
			return nil, err
		}
		opts.WireGuard = strings.HasPrefix(proxyURI, "[") || strings.HasPrefix(proxyURI, "#")
	}
	a.mu.Lock()
	finish := make(chan struct{})
	a.finish = finish
	a.mu.Unlock()
	defer func() { a.mu.Lock(); a.finish = nil; a.mu.Unlock() }()
	domainList := opts.Domains
	if opts.Mode == engines.ModeSelective && opts.Preset == "blocked-only" && len(domainList) == 0 {
		domainList, err = a.GetDomains()
		if err != nil {
			return nil, err
		}
	}
	profile := engines.ConfigRequest{
		Mode:           opts.Mode,
		Preset:         opts.Preset,
		DomainSuffixes: domainList,
		UpstreamIP:     opts.UpstreamIP,
		ProxyURI:       proxyURI,
	}
	if opts.WireGuard {
		profile.WireGuard, profile.ProxyURI = proxyURI, ""
	}
	return a.orch.RunWizard(ctx, cfg, orchestrator.WizardRequest{
		Profile:          profile,
		PilotIP:          opts.PilotIP,
		InstallPermanent: opts.InstallPermanent,
		Finish:           finish,
	}, opts.Trust)
}

func (a *App) RunAutoSetup(password, proxyURI string, opts OptionalOverrides) (*AutoSetupResult, error) {
	opts.InstallPermanent = false
	res, err := a.RunWizard(password, proxyURI, opts)
	if err != nil {
		return nil, err
	}
	return &AutoSetupResult{Pilot: res.Pilot, HostKeyChanged: res.HostKeyChanged}, nil
}

func (a *App) FinishAutoSetup() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.finish != nil {
		close(a.finish)
		a.finish = nil
	}
}
