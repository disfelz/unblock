package orchestrator

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/disfelz/unblock/internal/drivers/all"
	"github.com/disfelz/unblock/internal/engines"
	"github.com/disfelz/unblock/internal/engines/singbox"
	"github.com/disfelz/unblock/internal/transport"
)

type permFixture struct {
	files      map[string][]byte
	calls      []string
	failVerify bool
	installed  bool
}

func (f *permFixture) ReadFile(_ context.Context, p string, _ int) ([]byte, error) {
	if b, ok := f.files[p]; ok {
		return b, nil
	}
	return nil, transport.ErrFileMissing
}

func (f *permFixture) WriteFile(_ context.Context, p string, data []byte, _ string, _ func(int64, int64)) error {
	f.files[p] = data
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
		return &transport.ExecResult{}, nil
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

func TestInstallPermanentAndAutoUninstallOnVerifyFail(t *testing.T) {
	for _, fail := range []bool{false, true} {
		o := New(all.DefaultRegistry(), singbox.New(), singbox.Upstream, nil)
		o.backupRoot = t.TempDir()
		o.fetch = func(context.Context, string, string, bool) ([]byte, error) {
			return []byte("\x7fELF synthetic"), nil
		}
		fx := &permFixture{files: map[string][]byte{}, failVerify: fail}
		prof := engines.ConfigRequest{Mode: engines.ModeSelective, Preset: "ru-direct", ProxyURI: "trojan://secret@198.51.100.4:443"}
		res, err := o.installPermanent(t.Context(), fx, "192.168.31.1", prof)
		if fail {
			if err == nil || fx.installed || !strings.Contains(strings.Join(fx.calls, ","), "auto_uninstall") {
				t.Fatalf("expected auto uninstall on failed verify: res=%+v err=%v calls=%v", res, err, fx.calls)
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
