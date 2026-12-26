package orchestrator

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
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

func readInstall(ctx context.Context, c interface {
	ReadFile(context.Context, string, int) ([]byte, error)
}, p *probe.DevicePassport) (*installedDomainConfig, error) {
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
	return &installedDomainConfig{meta: meta, rawMeta: raw, base: base}, nil
}
func readDomainMetadata(ctx context.Context, c domainSSH, p *probe.DevicePassport) (*installedDomainConfig, error) {
	info, err := readInstall(ctx, c, p)
	if err != nil {
		return nil, err
	}
	meta := info.meta
	if meta.Mode != "" && meta.Mode != engines.ModeSelective || meta.Preset != "" && meta.Preset != "blocked-only" {
		return nil, singbox.ErrNotBlockedOnly
	}
	return info, nil
}

type domainSnapshot struct {
	name    string
	raw     []byte
	domains []string
}

func (i *installedDomainConfig) readDomains(ctx context.Context, c domainSSH) ([]string, error) {
	snapshot, err := i.readDomainSnapshot(ctx, c)
	if err != nil {
		return nil, err
	}
	return snapshot.domains, nil
}

func (i *installedDomainConfig) readDomainSnapshot(ctx context.Context, c domainSSH) (*domainSnapshot, error) {
	for _, name := range []string{"domains.txt", "dnsmasq-unblock.conf", "config.json"} {
		data, err := c.ReadFile(ctx, path.Join(i.base, name), domainFileLimit)
		if errors.Is(err, transport.ErrFileMissing) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("чтение %s: %w", name, err)
		}
		var suffixes []string
		switch name {
		case "domains.txt":
			suffixes, err = singbox.NormalizeDomainSuffixes(strings.Fields(string(data)))
		case "dnsmasq-unblock.conf":
			var values []string
			for _, line := range strings.Split(string(data), "\n") {
				if value, ok := strings.CutPrefix(strings.TrimSpace(line), "ipset=/"); ok {
					if names, ok := strings.CutSuffix(value, "/unblock"); ok {
						values = append(values, strings.Split(names, "/")...)
					}
				}
			}
			suffixes, err = singbox.NormalizeDomainSuffixes(values)
		case "config.json":
			suffixes, err = singbox.ReadBlockedDomains(data)
		}
		if err != nil {
			return nil, err
		}
		return &domainSnapshot{name: name, raw: data, domains: suffixes}, nil
	}
	return nil, errors.New("в установленном UNBLOCK не найден список доменов")
}

func sameDomainSet(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func (o *Orchestrator) UpdateDomains(ctx context.Context, target transport.Config, values []string) (*UpdateDomainsResult, error) {
	return o.updateRemoteDomains(ctx, target, values, nil)
}

// UpdateDomainsChecked requires the exact domain set previously displayed by the GUI.
func (o *Orchestrator) UpdateDomainsChecked(ctx context.Context, target transport.Config, values, expected []string) (*UpdateDomainsResult, error) {
	baseline, err := singbox.NormalizeDomainSuffixes(expected)
	if err != nil {
		return nil, errors.New("Сначала прочитайте список с роутера")
	}
	return o.updateRemoteDomains(ctx, target, values, baseline)
}

func (o *Orchestrator) updateRemoteDomains(ctx context.Context, target transport.Config, values, expected []string) (*UpdateDomainsResult, error) {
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
	return o.updateDomainsWithBaseline(ctx, c, p, suffixes, expected)
}

func (o *Orchestrator) updateDomains(ctx context.Context, c domainSSH, p *probe.DevicePassport, suffixes []string) (*UpdateDomainsResult, error) {
	return o.updateDomainsWithBaseline(ctx, c, p, suffixes, nil)
}

func (o *Orchestrator) updateDomainsWithBaseline(ctx context.Context, c domainSSH, p *probe.DevicePassport, suffixes, expected []string) (*UpdateDomainsResult, error) {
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
	if expected != nil {
		snapshot, err := i.readDomainSnapshot(ctx, c)
		if err != nil {
			return nil, err
		}
		if !sameDomainSet(snapshot.domains, expected) {
			return nil, errors.New("Список на роутере изменился. Прочитайте его заново; ничего не записано.")
		}
		files["domain-source.name"] = []byte(snapshot.name + "\n")
		files["domain-source.expected"] = snapshot.raw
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
	if err := stageConfiguration(ctx, c, stage, files); err != nil {
		return nil, err
	}
	o.emit("domains", "Применение списка доменов и проверка службы", 70)
	res, err := c.Run(ctx, "sh -s", strings.NewReader(drivers.DomainUpdateScript(i.base, stage, runBin, dnsDir, p.TotalRAMMB)))
	if err != nil {
		return nil, fmt.Errorf("результат обновления доменов неизвестен. Проверьте роутер и перечитайте список. Ошибка связи: %w", err)
	}
	if res.ExitCode != 0 {
		reason := map[int]string{
			81: "установка изменилась, занята или не прошла проверку владения. Прочитайте список заново",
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
	if !healthReport(res.Stdout).ServiceRunning {
		return nil, errors.New("результат обновления неизвестен. Проверьте службу и перечитайте список")
	}
	o.emit("done", "Список доменов обновлён", 100)
	return &UpdateDomainsResult{DomainCount: len(suffixes), StaticCIDRCount: len(cidrs), HotReload: i.meta.IpsetMode, Verify: healthReport(res.Stdout)}, nil
}
