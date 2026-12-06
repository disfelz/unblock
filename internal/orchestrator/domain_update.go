package orchestrator

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/disfelz/unblock/internal/artifacts"
	"github.com/disfelz/unblock/internal/discovery"
	"github.com/disfelz/unblock/internal/drivers"
	"github.com/disfelz/unblock/internal/engines"
	"github.com/disfelz/unblock/internal/engines/singbox"
	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
)

type UpdateDomainsResult struct {
	DomainCount     int          `json:"domain_count"`
	StaticCIDRCount int          `json:"static_cidr_count"`
	HotReload       bool         `json:"hot_reload"`
	Verify          HealthReport `json:"verify"`
}

type domainSSH interface {
	Run(context.Context, string, io.Reader) (*transport.ExecResult, error)
	ReadFile(context.Context, string, int) ([]byte, error)
	WriteFile(context.Context, string, []byte, string, func(int64, int64)) error
}

const domainFileLimit = 8 << 20 // An installation can contain 8192 DNS suffixes.

type installedDomainConfig struct {
	meta    permanentMeta
	rawMeta []byte
	base    string
}

func dialDomainRouter(ctx context.Context, target transport.Config) (*transport.Client, string, error) {
	if target.Host == "" {
		discoverCtx, stop := context.WithTimeout(ctx, 8*time.Second)
		target.Host = discovery.Recommended(discovery.DiscoverRouters(discoverCtx))
		stop()
		if target.Host == "" {
			return nil, "", errors.New("роутер с доступным SSH не найден")
		}
	}
	if target.Port == 0 {
		target.Port = 22
	}
	if target.Username == "" {
		target.Username = "root"
	}
	c, err := transport.AutoDial(ctx, target, nil)
	return c, target.Host, err
}

func (*Orchestrator) ReadInstalledDomains(ctx context.Context, target transport.Config) ([]string, error) {
	c, host, err := dialDomainRouter(ctx, target)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	p, err := probe.Inspect(ctx, c, host)
	if err != nil {
		return nil, err
	}
	return readInstalledDomains(ctx, c, p)
}

func readInstalledDomains(ctx context.Context, c domainSSH, p *probe.DevicePassport) ([]string, error) {
	installed, err := readDomainMetadata(ctx, c, p)
	if err != nil {
		return nil, err
	}
	return installed.readDomains(ctx, c)
}

func readDomainMetadata(ctx context.Context, c domainSSH, p *probe.DevicePassport) (*installedDomainConfig, error) {
	switch p.PersistentDir {
	case "/data/unblock", "/etc/unblock", "/opt/etc/unblock", "/jffs/unblock", "/etc/storage/unblock", "/opt/unblock":
	default:
		return nil, errors.New("не удалось подтвердить каталог постоянной установки UNBLOCK")
	}
	base := p.PersistentDir
	raw, err := c.ReadFile(ctx, path.Join(base, "permanent.json"), 64<<10)
	if errors.Is(err, transport.ErrFileMissing) {
		return nil, errors.New("постоянная установка UNBLOCK не найдена")
	}
	if err != nil {
		return nil, fmt.Errorf("чтение permanent.json: %w", err)
	}
	var meta permanentMeta
	if json.Unmarshal(raw, &meta) != nil || meta.Mechanism == "" || meta.Base != "" && meta.Base != base {
		return nil, errors.New("метаданные постоянной установки повреждены или не совпадают с каталогом")
	}
	if meta.Mode != "" && meta.Mode != engines.ModeSelective || meta.Preset != "" && meta.Preset != "blocked-only" {
		return nil, singbox.ErrNotBlockedOnly
	}
	return &installedDomainConfig{meta: meta, rawMeta: raw, base: base}, nil
}

func (i *installedDomainConfig) readDomains(ctx context.Context, c domainSSH) ([]string, error) {
	for _, name := range []string{"domains.txt", "dnsmasq-unblock.conf", "config.json"} {
		data, err := c.ReadFile(ctx, path.Join(i.base, name), domainFileLimit)
		if errors.Is(err, transport.ErrFileMissing) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("чтение %s: %w", name, err)
		}
		switch name {
		case "domains.txt":
			return singbox.NormalizeDomainSuffixes(strings.Fields(string(data)))
		case "dnsmasq-unblock.conf":
			var values []string
			for _, line := range strings.Split(string(data), "\n") {
				if value, ok := strings.CutPrefix(strings.TrimSpace(line), "ipset=/"); ok {
					if names, ok := strings.CutSuffix(value, "/unblock"); ok {
						values = append(values, strings.Split(names, "/")...)
					}
				}
			}
			return singbox.NormalizeDomainSuffixes(values)
		case "config.json":
			return singbox.ReadBlockedDomains(data)
		}
	}
	return nil, errors.New("в установленном UNBLOCK не найден список доменов")
}

func (o *Orchestrator) UpdateDomains(ctx context.Context, target transport.Config, values []string) (*UpdateDomainsResult, error) {
	suffixes, err := singbox.NormalizeDomainSuffixes(values)
	if err != nil {
		return nil, err
	}
	c, host, err := dialDomainRouter(ctx, target)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	p, err := probe.Inspect(ctx, c, host)
	if err != nil {
		return nil, err
	}
	return o.updateDomains(ctx, c, p, suffixes)
}

func (o *Orchestrator) updateDomains(ctx context.Context, c domainSSH, p *probe.DevicePassport, suffixes []string) (*UpdateDomainsResult, error) {
	i, err := readDomainMetadata(ctx, c, p)
	if err != nil {
		return nil, err
	}
	if !p.IsRoot || !p.HasFlock {
		return nil, errors.New("обновление доменов требует root по SSH и утилиту flock")
	}
	cidrs := singbox.ExtraAppCIDRs(suffixes)
	files := map[string][]byte{
		"domains.txt.new":         []byte(strings.Join(suffixes, "\n") + "\n"),
		"permanent.json.expected": i.rawMeta,
	}
	dnsDir := ""
	runBin := path.Join(i.base, "sing-box")
	if i.meta.Strategy == artifacts.PersistentGzip {
		runBin = path.Join(drivers.RuntimeDir, "sing-box")
	}
	if i.meta.IpsetMode {
		dnsDir = i.meta.DnsmasqConfDir
		if dnsDir == "" {
			dnsDir = p.DnsmasqConfDir
		}
		if i.meta.Mechanism != "tun_iptables" || !p.SupportsIpsetSelective() || dnsDir != p.DnsmasqConfDir || !probe.ValidDnsmasqConfDir(dnsDir) {
			return nil, errors.New("не удалось подтвердить каталог включений dnsmasq и режим ipset")
		}
		dns, static, err := drivers.RenderIpsetDomainFiles(suffixes, cidrs)
		if err != nil {
			return nil, err
		}
		files["dnsmasq-unblock.conf.new"] = []byte(dns)
		files["ipset-static.restore.new"] = []byte(static)
	} else {
		oldConfig, err := c.ReadFile(ctx, path.Join(i.base, "config.json"), domainFileLimit)
		if err != nil {
			return nil, fmt.Errorf("чтение config.json: %w", err)
		}
		config, err := singbox.PatchBlockedDomains(oldConfig, suffixes)
		if err != nil {
			return nil, err
		}
		files["config.json.expected"] = oldConfig
		files["config.json.new"] = config
	}
	var meta map[string]json.RawMessage
	_ = json.Unmarshal(i.rawMeta, &meta) // already validated by readDomainMetadata
	meta["updated_at_utc"], _ = json.Marshal(time.Now().UTC())
	meta["domain_count"], _ = json.Marshal(len(suffixes))
	meta["mode"], _ = json.Marshal(engines.ModeSelective)
	meta["preset"], _ = json.Marshal("blocked-only")
	meta["base"], _ = json.Marshal(i.base)
	if dnsDir != "" {
		meta["dnsmasq_conf_dir"], _ = json.Marshal(dnsDir)
	}
	files["permanent.json.new"], _ = json.MarshalIndent(meta, "", "  ")

	stage := path.Join(i.base, ".domains-"+rand.Text())
	o.emit("domains", "Подготовка списка доменов", 25)
	if err := checked(ctx, c, "подготовка обновления доменов", "mkdir -m 700 "+transport.ShellQuote(stage), nil); err != nil {
		return nil, err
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
			return nil, fmt.Errorf("загрузка временных файлов обновления: %w", err)
		}
	}
	o.emit("domains", "Применение списка доменов и проверка службы", 70)
	res, err := c.Run(ctx, "sh -s", strings.NewReader(drivers.DomainUpdateScript(i.base, stage, runBin, dnsDir, p.TotalRAMMB)))
	if err != nil {
		return nil, fmt.Errorf("не удалось получить итог обновления доменов: %w", err)
	}
	if res.ExitCode != 0 {
		reason := map[int]string{
			81: "установка изменилась, занята другой операцией или не прошла проверку владения",
			82: "новая конфигурация не прошла проверку",
			83: "не удалось заменить файлы или набор ipset",
			84: "не удалось перезапустить службу или подтвердить её работу",
			85: "операция была прервана",
			86: "откат не завершился, предыдущие файлы сохранены в каталоге обновления",
		}[res.ExitCode]
		if reason == "" {
			reason = "ошибка на роутере"
		}
		return nil, fmt.Errorf("обновление доменов: %s (код %d)", reason, res.ExitCode)
	}
	o.emit("done", "Список доменов обновлён", 100)
	return &UpdateDomainsResult{DomainCount: len(suffixes), StaticCIDRCount: len(cidrs), HotReload: i.meta.IpsetMode, Verify: healthReport(res.Stdout)}, nil
}
