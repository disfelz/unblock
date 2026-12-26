package orchestrator

import (
	"context"
	"errors"
	"github.com/disfelz/unblock/internal/domains"
	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
	"net/netip"
	"regexp"
	"strings"
)

type AddressCheck struct {
	Address string
	IPSet   *bool
	Route   string
}
type Diagnostic struct {
	Engine    string
	Mechanism string
	Rules     *bool
	Autostart *bool
	Config    *bool
	Health    *HealthReport
	Domain    string
	Matches   *bool
	IPSetMode bool
	Addresses []AddressCheck
}

func (o *Orchestrator) Diagnose(ctx context.Context, cfg transport.Config, raw string) (*Diagnostic, error) {
	var name string
	if strings.TrimSpace(raw) != "" {
		var ok bool
		name, ok = domains.Normalize(raw)
		if !ok {
			return nil, errors.New("введите один домен или URL без пароля")
		}
	}
	if cfg.Host == "" {
		return nil, errors.New("сначала выберите роутер")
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
	return inspectSite(ctx, c, p, name)
}

func inspectSite(ctx context.Context, c domainSSH, p *probe.DevicePassport, name string) (*Diagnostic, error) {
	d := &Diagnostic{Domain: name}
	if name != "" && !domains.ValidDomain(name) {
		return nil, errors.New("недопустимый домен")
	}
	if p.PermanentInstalled {
		m, err := readInstall(ctx, c, p)
		if err != nil {
			return nil, err
		}
		d.IPSetMode = m.meta.IpsetMode
		if regexp.MustCompile("^[0-9]+[.][0-9]+[.][0-9]+$").MatchString(m.meta.EngineVersion) {
			d.Engine = m.meta.EngineVersion
		}
		switch m.meta.Mechanism {
		case "tun", "tun_iptables", "tun_nftables", "iptables", "nftables":
			d.Mechanism = m.meta.Mechanism
		}
		if name != "" && m.meta.Mode == "selective" && m.meta.Preset == "blocked-only" {
			list, err := m.readDomains(ctx, c)
			if err != nil {
				return nil, err
			}
			match := false
			for _, s := range list {
				if name == s || strings.HasSuffix(name, "."+s) {
					match = true
					break
				}
			}
			d.Matches = &match
		}
		scriptBody := "BASE=" + transport.ShellQuote(m.base) + "\n" + statusScript
		// Measurements are initiated by the dedicated button. Never run user-provided commands.
		if name == "" {
			scriptBody += "\n[ -x \"$BASE/verify.sh\" ] && [ ! -L \"$BASE/verify.sh\" ] && \"$BASE/verify.sh\" || exit 1\n"
		}
		res, err := c.Run(ctx, "sh -s", strings.NewReader(scriptBody))
		if err != nil || res.ExitCode != 0 {
			return nil, errors.New("не удалось получить полную диагностику установки")
		}
		d.Config = flagResult(res.Stdout, "config")
		d.Rules = flagResult(res.Stdout, "rules")
		d.Autostart = flagResult(res.Stdout, "autostart")
		if flagResult(res.Stdout, "service_running") != nil {
			h := healthReport(res.Stdout)
			d.Health = &h
		}
	}
	if name == "" {
		return d, nil
	}
	r, err := c.Run(ctx, "sh -s", strings.NewReader("command -v nslookup >/dev/null || exit 1\nnslookup "+transport.ShellQuote(name)+" 127.0.0.1 2>/dev/null\n"))
	if err != nil || r.ExitCode != 0 {
		return nil, errors.New("DNS роутера не вернул ответ или nslookup недоступен")
	}
	for _, ip := range lookupAnswers(r.Stdout) {
		item := AddressCheck{Address: ip.String()}
		if ip.Is4() {
			cmd := "ip -4 route get " + ip.String() + " 2>/dev/null | head -n 1\n"
			if d.IPSetMode {
				cmd += "if ipset list -n unblock >/dev/null 2>&1; then if ipset test unblock " + ip.String() + " >/dev/null 2>&1; then echo member=1; else [ \"$?\" = 1 ] && echo member=0; fi; fi\n"
			}
			resp, err := c.Run(ctx, "sh -s", strings.NewReader(cmd))
			if err != nil {
				return nil, errors.New("не удалось завершить проверку маршрутов")
			}
			item.IPSet = flagResult(resp.Stdout, "member")
			fields := strings.Fields(strings.Split(resp.Stdout, "\n")[0])
			for i, v := range fields {
				if v == "dev" && i+1 < len(fields) {
					item.Route = "other"
					if fields[i+1] == probe.TunInterface {
						item.Route = "unblock"
					}
					break
				}
			}
		}
		d.Addresses = append(d.Addresses, item)
	}
	if len(d.Addresses) == 0 {
		return nil, errors.New("не удалось распознать адреса в ответе DNS")
	}
	return d, nil
}

func flagResult(output, key string) *bool {
	for _, line := range strings.Split(output, "\n") {
		if line == key+"=1" || line == key+"=0" {
			v := line == key+"=1"
			return &v
		}
	}
	return nil
}

func lookupAnswers(s string) []netip.Addr {
	var answers []netip.Addr
	seen := map[netip.Addr]bool{}
	inAnswer := false
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Name:") {
			inAnswer = true
			continue
		}
		if !inAnswer || !strings.HasPrefix(line, "Address") {
			continue
		}
		_, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		f := strings.Fields(v)
		if len(f) == 0 {
			continue
		}
		ip, err := netip.ParseAddr(f[0])
		if err != nil || ip.Zone() != "" || seen[ip] {
			continue
		}
		seen[ip] = true
		answers = append(answers, ip)
		if len(answers) == 8 {
			break
		}
	}
	return answers
}

const statusScript = `
if [ -s "$BASE/config.json" ] && [ ! -L "$BASE/config.json" ]; then echo config=1; else echo config=0; fi
if [ ! -f "$BASE/rules-owned" ]; then echo rules=0
elif command -v iptables >/dev/null && iptables -t mangle -S UNBLOCK 2>/dev/null | grep -q '^-A UNBLOCK '; then echo rules=1
elif command -v nft >/dev/null && nft list table inet unblock 2>/dev/null | grep -q 'jump pilot'; then echo rules=1
fi
if command -v uci >/dev/null && [ "$(uci -q get firewall.unblock_autostart.path)" = "$BASE/start.sh" ] && [ "$(uci -q get firewall.unblock_autostart.enabled)" = 1 ]; then echo autostart=1
elif [ -f /etc/crontabs/root ] && grep -F "$BASE/start.sh" /etc/crontabs/root | grep -q '# unblock-autostart'; then echo autostart=1
elif [ -x /etc/init.d/unblock ] && /etc/init.d/unblock enabled >/dev/null 2>&1; then echo autostart=1
fi
exit_status=0
`
