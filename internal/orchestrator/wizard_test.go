package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/disfelz/unblock/internal/drivers/all"
	"github.com/disfelz/unblock/internal/engines"
	"github.com/disfelz/unblock/internal/engines/singbox"
	"github.com/disfelz/unblock/internal/transport"
)

type permFixture struct {
	files      map[string][]byte
	modes      map[string]string
	ipset      bool
	calls      []string
	failVerify bool
	startCode  int
	installed  bool
}

func (f *permFixture) ReadFile(_ context.Context, p string, _ int) ([]byte, error) {
	if b, ok := f.files[p]; ok {
		return b, nil
	}
	return nil, transport.ErrFileMissing
}

func (f *permFixture) WriteFile(_ context.Context, p string, data []byte, mode string, _ func(int64, int64)) error {
	f.files[p] = data
	if f.modes != nil {
		f.modes[p] = mode
	}
	f.calls = append(f.calls, "write:"+p)
	return nil
}

func (f *permFixture) WriteOwnedFile(_ context.Context, p string, data []byte, _ string, _ func(int64, int64), _ string, _ []byte) error {
	f.files[p] = data
	return nil
}

func (f *permFixture) Run(_ context.Context, cmd string, in io.Reader) (*transport.ExecResult, error) {
	var stdin string
	if in != nil {
		b, _ := io.ReadAll(in)
		stdin = string(b)
	}
	switch {
	case cmd == "sh -s" && strings.Contains(stdin, "===XIAOMI_VER==="):
		f.calls = append(f.calls, "probe")
		out := strings.Replace(passportResponse, "data 100 1 9510 9% /data", "data 100 1 20000 9% /data", 1)
		out = strings.Replace(out, "===END===", "===HAS_UCI===\n1\n===HAS_TUN===\n1\n===IP_ADDRS===\nbr-lan 192.168.31.1\n===END===", 1)
		if f.ipset {
			out = strings.Replace(out, "===END===", "===HAS_IPSET===\n1\n===HAS_XT_SET===\n1\n===HAS_DNSMASQ_IPSET===\n1\n===DNSMASQ_CONF_DIR===\n/tmp/dnsmasq.d\n===END===", 1)
		}
		return &transport.ExecResult{Stdout: out}, nil
	case strings.HasPrefix(cmd, "ip -4") || cmd == "iptables-save":
		return &transport.ExecResult{Stdout: "fixture\n"}, nil
	case strings.HasSuffix(cmd, "/check.sh'"):
		f.calls = append(f.calls, "check")
		return &transport.ExecResult{}, nil
	case strings.HasSuffix(cmd, "/enable-autostart.sh'"):
		f.calls = append(f.calls, "autostart")
		f.installed = true
		return &transport.ExecResult{}, nil
	case strings.HasSuffix(cmd, "/start.sh'"):
		f.calls = append(f.calls, "start")
		return &transport.ExecResult{ExitCode: f.startCode, Stdout: "synthetic password=fixture-token"}, nil
	case strings.HasSuffix(cmd, "/verify.sh'"):
		f.calls = append(f.calls, "verify")
		if f.failVerify {
			return &transport.ExecResult{Stdout: "service_running=0\ndirect_https_ok=0\ntunnel_https_ok=0\n"}, nil
		}
		return &transport.ExecResult{Stdout: "service_running=1\ndns_ok=1\ndirect_https_ok=1\ntunnel_https_ok=1\ntunnel_dns_ok=1\n"}, nil
	case cmd == "sh -s" && strings.Contains(stdin, "unblock_autostart"):
		f.calls = append(f.calls, "auto_uninstall")
		f.installed = false
		clear(f.files)
		return &transport.ExecResult{}, nil
	case strings.Contains(cmd, "uninstall.sh"):
		f.calls = append(f.calls, "uninstall")
		f.installed = false
		clear(f.files)
		return &transport.ExecResult{}, nil
	case strings.Contains(cmd, "for proc in"):
		f.calls = append(f.calls, "clean_check")
		return &transport.ExecResult{}, nil
	default:
		return &transport.ExecResult{}, nil
	}
}

func TestInstallPermanentAndAutoUninstallOnFailure(t *testing.T) {
	for _, tc := range []struct {
		failVerify bool
		startCode  int
	}{{}, {failVerify: true}, {startCode: 73}} {
		o := New(all.DefaultRegistry(), singbox.New(), singbox.Upstream, nil)
		o.backupRoot = t.TempDir()
		o.fetch = func(context.Context, string, string, bool) ([]byte, error) {
			return []byte("\x7fELF synthetic"), nil
		}
		fx := &permFixture{files: map[string][]byte{}, failVerify: tc.failVerify, startCode: tc.startCode}
		prof := engines.ConfigRequest{Mode: engines.ModeSelective, Preset: "ru-direct", ProxyURI: "trojan://secret@198.51.100.4:443"}
		res, err := o.installPermanent(t.Context(), fx, "192.168.31.1", prof)
		if tc.failVerify || tc.startCode != 0 {
			if err == nil || fx.installed || !strings.Contains(strings.Join(fx.calls, ","), "auto_uninstall") {
				t.Fatalf("expected auto uninstall on failed install: res=%+v err=%v calls=%v", res, err, fx.calls)
			}
			if tc.startCode != 0 && !strings.Contains(err.Error(), "интерфейс unblock0 не появился за 10 секунд (код 73)") {
				t.Fatalf("missing specific start failure: %v", err)
			}
		} else {
			if err != nil || !res.Installed || res.AutostartMode != "miwifi_uci" || res.Mechanism != "tun_iptables" || !fx.installed {
				t.Fatalf("expected successful tun_iptables permanent install: res=%+v err=%v", res, err)
			}
			un, err := o.uninstallPermanent(t.Context(), fx, "192.168.31.1")
			if err != nil || !un.Clean || fx.installed {
				t.Fatalf("expected clean uninstall: %+v %v", un, err)
			}
		}
	}
}

func TestPermanentIpsetPlanUploadsAssetsBeforeStart(t *testing.T) {
	o := New(all.DefaultRegistry(), singbox.New(), singbox.Upstream, nil)
	o.backupRoot = t.TempDir()
	o.fetch = func(context.Context, string, string, bool) ([]byte, error) { return []byte("synthetic"), nil }
	fx := &permFixture{files: make(map[string][]byte), modes: make(map[string]string), ipset: true}
	req := engines.ConfigRequest{
		Mode: engines.ModeSelective, Preset: "blocked-only", ProxyURI: "trojan://synthetic@198.51.100.4",
		DomainSuffixes: []string{" *.Telegram.org. "},
	}
	res, err := o.installPermanent(t.Context(), fx, "192.168.31.1", req)
	if err != nil || !res.Installed {
		t.Fatalf("install: %+v, %v", res, err)
	}
	for name, want := range map[string]string{
		"dnsmasq-unblock.conf": "server=/telegram.org/127.0.0.1#7894",
		"ipset-static.restore": "add unblock 149.154.160.0/20 timeout 0 -exist",
		"domains.txt":          "telegram.org\n",
	} {
		path := "/data/unblock/" + name
		wrote := slices.Index(fx.calls, "write:"+path)
		if wrote < 0 || wrote >= slices.Index(fx.calls, "start") || fx.modes[path] != "0600" ||
			!strings.Contains(string(fx.files[path]), want) {
			t.Errorf("asset %s missing, invalid, or uploaded after start: %v", name, fx.calls)
		}
	}
	var meta permanentMeta
	if err := json.Unmarshal(fx.files["/data/unblock/permanent.json"], &meta); err != nil || !meta.IpsetMode ||
		meta.Mode != engines.ModeSelective || meta.Preset != "blocked-only" || meta.DomainCount != 1 {
		t.Fatalf("missing ipset mode: %+v, %v", meta, err)
	}
}

func TestCheckedExplainsPermanentStartFailures(t *testing.T) {
	for _, tc := range []struct {
		code int
		want string
	}{
		{61, "permanent.json"}, {62, "очистить прежнее состояние"}, {63, "check.sh"},
		{64, "процесс sing-box завершился"}, {65, "/proc/<pid>/exe"}, {66, "rules-up.sh"},
		{71, "конфликт"}, {72, "уже существует"}, {73, "unblock0"},
		{74, "команда ip"}, {75, "iptables"}, {76, "nftables"}, {77, "ipset"}, {78, "dnsmasq"}, {99, "роутер вернул код"},
	} {
		fx := &permFixture{startCode: tc.code}
		err := checked(t.Context(), fx, "запуск службы UNBLOCK", "/data/unblock/start.sh'", nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) ||
			!strings.Contains(err.Error(), fmt.Sprintf("код %d", tc.code)) ||
			strings.Contains(err.Error(), "fixture-token") {
			t.Errorf("code %d: unexpected error: %v", tc.code, err)
		}
	}
}
