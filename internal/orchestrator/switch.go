package orchestrator

import (
	"context"
	"crypto/rand"
	"errors"
	"github.com/disfelz/unblock/internal/artifacts"
	"github.com/disfelz/unblock/internal/drivers"
	"github.com/disfelz/unblock/internal/engines"
	"github.com/disfelz/unblock/internal/engines/singbox"
	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
	"path"
	"strings"
	"time"
)

func healthyHTTPS(h HealthReport) bool {
	return h.ServiceRunning && h.DirectHTTPSOK != nil && *h.DirectHTTPSOK && h.TunnelHTTPSOK != nil && *h.TunnelHTTPSOK
}

func (o *Orchestrator) SwitchServer(ctx context.Context, cfg transport.Config, raw string) (*HealthReport, error) {
	if cfg.Host == "" || cfg.Fingerprint == "" {
		return nil, errors.New("сначала проверьте роутер и его ключ")
	}
	parsed, err := singbox.NormalizeProfile(raw)
	if err != nil {
		return nil, err
	}
	req := engines.ConfigRequest{}
	if parsed["type"] == "wireguard" {
		req.WireGuard = raw
	} else {
		req.ProxyURI = raw
	}
	c, host, err := dialDomainRouter(ctx, cfg)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	p, err := probe.Inspect(ctx, c, host)
	if err != nil {
		return nil, err
	}
	if err := singbox.New().ResolveUpstream(ctx, &req); err != nil {
		return nil, err
	}
	return switchInstalled(ctx, c, p, req)
}

func switchInstalled(ctx context.Context, c domainSSH, p *probe.DevicePassport, req engines.ConfigRequest) (*HealthReport, error) {
	if !p.PermanentInstalled || !p.HasFlock || !p.IsRoot {
		return nil, singbox.ErrSwitch
	}
	inst, err := readInstall(ctx, c, p)
	if err != nil {
		return nil, err
	}
	engine, err := artifacts.Load()
	if err != nil {
		return nil, err
	}
	if inst.meta.EngineVersion != engine.Version || inst.meta.Base != inst.base ||
		(inst.meta.Mechanism != "tun_iptables" && inst.meta.Mechanism != "iptables") ||
		(inst.meta.Strategy != artifacts.PersistentGzip && inst.meta.Strategy != artifacts.PersistentRaw) {
		return nil, singbox.ErrSwitch
	}
	old, err := c.ReadFile(ctx, path.Join(inst.base, "config.json"), domainFileLimit)
	if err != nil {
		return nil, errors.New("не удалось прочитать действующую конфигурацию")
	}
	config, prev, addr, err := singbox.SwitchOutbound(old, req)
	if err != nil {
		return nil, err
	}
	rules, err := c.ReadFile(ctx, path.Join(inst.base, "rules-up.sh"), 512<<10)
	if err != nil {
		return nil, singbox.ErrSwitch
	}
	pattern := "iptables -w 2 -t mangle -A UNBLOCK -d " + prev.String() + "/32 -j RETURN || exit 75\n"
	if strings.Count(string(rules), pattern) != 1 || strings.Count(string(rules), prev.String()+"/32") != 1 {
		return nil, singbox.ErrSwitch
	}
	replacement := strings.Replace(string(rules), pattern, strings.Replace(pattern, prev.String(), addr.String(), 1), 1)
	runBin := path.Join(inst.base, "sing-box")
	if inst.meta.Strategy == artifacts.PersistentGzip {
		runBin = path.Join(drivers.RuntimeDir, "sing-box")
	}
	stage := path.Join(inst.base, ".server-"+rand.Text())
	files := map[string][]byte{"config.json.expected": old, "config.json.new": config, "rules-up.sh.expected": rules, "rules-up.sh.new": []byte(replacement), "permanent.json.expected": inst.rawMeta}
	if err := stageConfiguration(ctx, c, stage, files); err != nil {
		return nil, err
	}
	result, err := c.Run(ctx, "sh -s", strings.NewReader(drivers.ServerSwitchScript(inst.base, stage, runBin, engine.Version, p.TotalRAMMB)))
	unknown := errors.New("результат смены неизвестен. Проверьте службу и соединение по SSH перед повтором")
	if err != nil || result == nil {
		return nil, unknown
	}
	switch result.ExitCode {
	case 0:
		h := healthReport(result.Stdout)
		if !healthyHTTPS(h) || h.DNSOK == nil || !*h.DNSOK {
			return nil, unknown
		}
		return &h, nil
	case 81:
		return nil, errors.New("установка изменилась или занята. Повторите проверку роутера")
	case 82:
		return nil, errors.New("версия движка или конфигурация не прошла проверку. Смена отменена")
	case 83, 84, 85:
		return nil, errors.New("смена не выполнена. Проверьте службу и доступ в интернет")
	case 86:
		return nil, errors.New("откат не подтверждён. Файлы восстановления сохранены на роутере в " + stage)
	}
	return nil, unknown
}

func stageConfiguration(ctx context.Context, c domainSSH, stage string, files map[string][]byte) error {
	if err := checked(ctx, c, "создание временного каталога", "mkdir -m 700 "+transport.ShellQuote(stage), nil); err != nil {
		return err
	}
	for name, payload := range files {
		if err := c.WriteFile(ctx, path.Join(stage, name), payload, "0600", nil); err != nil {
			var cleanup strings.Builder
			cleanup.WriteString("rm -f")
			for file := range files {
				cleanup.WriteString(" " + script(stage, file))
			}
			cleanup.WriteString("\nrmdir " + transport.ShellQuote(stage))
			cleanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, _ = c.Run(cleanCtx, cleanup.String(), nil)
			return errors.New("не удалось загрузить временные файлы настройки")
		}
	}
	return nil
}
