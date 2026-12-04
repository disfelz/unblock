package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/disfelz/unblock/internal/artifacts"
	"github.com/disfelz/unblock/internal/clientcheck"
	"github.com/disfelz/unblock/internal/drivers"
	"github.com/disfelz/unblock/internal/drivers/miwifi"
	"github.com/disfelz/unblock/internal/engines"
	"github.com/disfelz/unblock/internal/engines/singbox"
	"github.com/disfelz/unblock/internal/transport"
)

const passportResponse = `===UNAME_M===
aarch64
===UNAME_R===
4.4.60
===XIAOMI_VER===
option HARDWARE 'RA72'
option ROM '1.0.122'
===ELF_HEADERS===
hex 7f454c460201010000000000000000000200b700
===DF_DATA===
data 100 1 9510 9% /data
===DF_TMP===
tmpfs 250000 0 204800 0% /tmp
===MEMTOTAL===
520000
===HAS_IPT===
1
===HAS_TPROXY===
1
===HAS_IP===
1
===HAS_GZIP===
1
===HAS_NOHUP===
0
===HAS_FLOCK===
1
===END===
`

type routerFixture struct {
	files  map[string][]byte
	calls  []string
	fail   string
	rules  bool
	armed  bool
	orphan bool
}

func (f *routerFixture) Run(_ context.Context, cmd string, in io.Reader) (*transport.ExecResult, error) {
	step, output := "", ""
	var input []byte
	if in != nil {
		input, _ = io.ReadAll(in)
	}
	switch {
	case cmd == "sh -s" && strings.Contains(string(input), "===XIAOMI_VER==="):
		step, output = "probe", passportResponse
		if f.orphan {
			output = strings.Replace(output, "===END===", "===PILOT_NETWORK_EVIDENCE===\nrule clear\nroute matches_pilot\nfirewall clear\n===END===", 1)
		}
	case strings.Contains(cmd, "route get"):
		step = "preflight"
	case strings.HasPrefix(cmd, "ip -4") || cmd == "iptables-save":
		step, output = "snapshot", "fixture dump\n"
	case strings.Contains(cmd, "mkdir -m 700"):
		if strings.Contains(cmd, "head -c 4097") {
			step = "reserve"
			var r owner
			if err := json.Unmarshal(input, &r); err != nil {
				return nil, err
			}
			f.files[drivers.LeaseDir+"/owner.json"] = input
			f.files[r.Base+"/owner.json"] = input
		} else {
			step = "lease"
		}
	case strings.HasSuffix(cmd, "/check.sh'"):
		step = "check"
	case strings.HasSuffix(cmd, "/watchdog.sh' arm"):
		step = "arm"
		f.armed = true
	case strings.HasSuffix(cmd, "/watchdog.sh' confirm"):
		step = "confirm"
		if !f.armed || f.calls[len(f.calls)-1] != "disconnect" {
			return nil, errors.New("timer was not checked after disconnect")
		}
	case strings.Contains(cmd, "/start.sh'"):
		if !f.armed {
			return nil, errors.New("start before watchdog")
		}
		step = "start"
		f.rules = true
	case strings.HasSuffix(cmd, "/verify.sh'"):
		f.files[drivers.PilotLogPath] = []byte("tls_handshake\nsynthetic password=secret123\n")
		step, output = "verify", "service_running=1\ndns_ok=unknown\ndirect_https_ok=1\ntunnel_https_ok=0\n"
		if f.fail == "verify" {
			output = "service_running=0\n"
		}
	case strings.HasPrefix(cmd, "sh -s -- "):
		step = "rollback"
		f.rules = false
		f.armed = false
		clear(f.files)
	case strings.Contains(cmd, "route del local 0.0.0.0/0"):
		step = "repair"
		f.orphan = false
	case strings.Contains(cmd, "for proc in"):
		step = "clean"
		if f.armed || f.rules || f.orphan || len(f.files) > 0 {
			return nil, errors.New("resources left")
		}
	default:
		return nil, errors.New("unexpected fixture command")
	}
	f.calls = append(f.calls, step)
	code := 0
	if step == f.fail && step != "verify" {
		code = 1
	}
	return &transport.ExecResult{Stdout: output, ExitCode: code}, nil
}

func (f *routerFixture) ReadFile(_ context.Context, path string, _ int) ([]byte, error) {
	if b, ok := f.files[path]; ok {
		return b, nil
	}
	return nil, transport.ErrFileMissing
}

func (f *routerFixture) WriteOwnedFile(_ context.Context, path string, data []byte, mode string, progress func(int64, int64), lease string, owner []byte) error {
	if string(f.files[lease+"/owner.json"]) != string(owner) {
		return errors.New("owner mismatch")
	}
	if strings.HasSuffix(path, "config.json") && (path != lease+"/config.json" || mode != "0600" || !f.armed) {
		return errors.New("config must be written into RAM after arming the timer")
	}
	f.calls = append(f.calls, "upload")
	f.files[path] = data
	if progress != nil {
		progress(int64(len(data)), int64(len(data)))
	}
	return nil
}

func TestPilotLifecycle(t *testing.T) {
	for _, fail := range []string{"", "preflight", "backup", "check", "confirm", "verify"} {
		t.Run("failure="+fail, func(t *testing.T) {
			o := New(drivers.NewRegistry(miwifi.New()), singbox.New(), singbox.Upstream, nil)
			o.backupRoot = t.TempDir()
			if fail == "backup" {
				o.backupRoot = filepath.Join(o.backupRoot, "file")
				if err := os.WriteFile(o.backupRoot, nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			o.fetch = func(context.Context, string, string, bool) ([]byte, error) { return []byte("\x7fELF synthetic"), nil }
			f := &routerFixture{files: map[string][]byte{}, fail: fail}
			req := Request{Confirmed: true, PilotIP: "192.168.31.22", Profile: engines.ConfigRequest{Mode: engines.ModeGlobal, ProxyURI: "trojan://synthetic-credential@198.51.100.4"}}
			result, err := o.applyPilot(t.Context(), f, "127.0.0.1", req, func(context.Context) (pilotSSH, func(), error) {
				return f, func() { f.calls = append(f.calls, "disconnect") }, nil
			})
			trace := strings.Join(f.calls, ",")
			if fail == "" {
				if err != nil || !f.armed || !f.rules || result.StorageStrategy != artifacts.PersistentRaw || result.Health.DNSOK != nil {
					t.Fatalf("unexpected result: %+v %v %s", result, err, trace)
				}
				meta, err := os.ReadFile(filepath.Join(result.BackupDir, "meta.json"))
				if err != nil || strings.Contains(string(meta), "synthetic-credential") {
					t.Fatal("invalid snapshot")
				}
				if !strings.Contains(trace, "preflight,snapshot,snapshot,snapshot,reserve") || !strings.HasSuffix(trace, "arm,disconnect,confirm,upload,check,start,verify") {
					t.Fatal(trace)
				}
				for range 2 {
					res, err := o.rollback(t.Context(), f, "127.0.0.1")
					if err != nil || !res.Clean {
						t.Fatalf("rollback: %+v %v", res, err)
					}
				}
			} else {
				if err == nil {
					t.Fatal("failure ignored")
				}
				if f.rules || f.armed || len(f.files) > 0 {
					t.Fatal("failed run left pilot resources")
				}
				if fail != "verify" && strings.Contains(trace, ",start") {
					t.Fatal("start after failure")
				}
				if (fail == "backup" || fail == "preflight") && strings.Contains(trace, ",reserve") {
					t.Fatal("write before successful backup")
				}
				if (fail == "check" || fail == "verify" || fail == "confirm") && !strings.HasSuffix(trace, ",rollback") {
					t.Fatal(trace)
				}
			}
		})
	}
}

func TestHealthReportWhitelist(t *testing.T) {
	h := healthReport("service_running=1\ndns_ok=unknown\ndns_probe_code=unavailable\ndirect_https_ok=1\ndirect_http_status=200\ntunnel_https_ok=0\ntunnel_curl_code=97\ntunnel_http_status=000\nraw=credential\n")
	if !h.ServiceRunning || h.DNSOK != nil || h.DirectHTTPSOK == nil || !*h.DirectHTTPSOK || h.TunnelHTTPSOK == nil || *h.TunnelHTTPSOK {
		t.Fatalf("health: %+v", h)
	}
	if len(h.ProbeCodes) != 3 || h.ProbeCodes["tunnel_curl_code"] != "97" || strings.Contains(h.RawDetails, "credential") {
		t.Fatalf("probe codes: %+v", h.ProbeCodes)
	}
}

type pcFixture struct{ started, checked bool }

func (p *pcFixture) CheckBeforePilot(context.Context) clientcheck.Measurement {
	p.started = true
	return clientcheck.Measurement{DNSOK: true, HTTPSOK: true}
}
func (p *pcFixture) CheckDuringPilot(_ context.Context, before clientcheck.Measurement) clientcheck.Result {
	p.checked = p.started
	return clientcheck.Result{Before: before, During: clientcheck.Measurement{DNSOK: true, HTTPSOK: true}}
}
func TestPilotMonitorRecoversOrphanAndReturnsSafeDiagnostics(t *testing.T) {
	pc := &pcFixture{}
	o := New(drivers.NewRegistry(miwifi.New()), singbox.New(), singbox.Upstream, nil)
	o.backupRoot = t.TempDir()
	o.clientChecks = pc
	o.fetch = func(context.Context, string, string, bool) ([]byte, error) { return []byte("\x7fELF synthetic"), nil }
	f := &routerFixture{files: map[string][]byte{}}
	dial := func(context.Context) (pilotSSH, func(), error) {
		return f, func() { f.calls = append(f.calls, "disconnect") }, nil
	}
	req := Request{PilotIP: "192.168.31.22", Confirmed: true, WaitCleanup: true, checkClient: true, Profile: engines.ConfigRequest{Mode: engines.ModeGlobal, ProxyURI: "trojan://synthetic@198.51.100.4"}}
	result, err := o.applyPilot(t.Context(), f, "127.0.0.1", req, dial)
	if err != nil {
		t.Fatal(err)
	}
	if !pc.checked || result.Client == nil || !strings.Contains(result.Health.SanitizedLogTail, "TLS") ||
		strings.Contains(result.Health.SanitizedLogTail, "secret123") {
		t.Fatalf("diagnostics: %+v", result)
	}
	clear(f.files)
	f.armed, f.rules = false, false
	f.orphan = true
	result.ExpiresAt = time.Now().Add(-4 * time.Second).UTC().Format(time.RFC3339Nano)
	o.monitorCleanup(t.Context(), transport.Config{Host: "127.0.0.1"}, result, dial, nil)
	if result.Status != "pilot_clean" || result.Cleanup == nil || !result.Cleanup.Clean || f.orphan || !strings.Contains(strings.Join(f.calls, ","), ",repair,") {
		t.Fatalf("cleanup: %+v, calls=%v", result, f.calls)
	}
}
