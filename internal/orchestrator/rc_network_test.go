package orchestrator

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/disfelz/unblock/internal/drivers"
	"github.com/disfelz/unblock/internal/drivers/miwifi"
	"github.com/disfelz/unblock/internal/engines"
	"github.com/disfelz/unblock/internal/engines/singbox"
	"github.com/disfelz/unblock/internal/transport"
)

type droppedPilot struct {
	*routerFixture
	lost bool
}

func (f *droppedPilot) Run(ctx context.Context, cmd string, in io.Reader) (*transport.ExecResult, error) {
	if f.lost {
		return nil, io.EOF
	}
	result, e := f.routerFixture.Run(ctx, cmd, in)
	if strings.Contains(cmd, "/start.sh'") && e == nil {
		f.lost = true
		return nil, io.EOF
	}
	return result, e
}
func TestPilotLostStartAcknowledgement(t *testing.T) {
	for _, recoverable := range []bool{false, true} {
		o := New(drivers.NewRegistry(miwifi.New()), singbox.New(), singbox.Upstream, nil)
		o.backupRoot = t.TempDir()
		o.fetch = func(context.Context, string, string, bool) ([]byte, error) { return []byte("\x7fELF synthetic"), nil }
		f := &droppedPilot{routerFixture: &routerFixture{files: map[string][]byte{}}}
		req := Request{Confirmed: true, PilotIP: "192.168.31.22", Profile: engines.ConfigRequest{Mode: engines.ModeGlobal, ProxyURI: "trojan://fake-only@198.51.100.4"}}
		result, e := o.applyPilot(t.Context(), f, "127.0.0.1", req, func(context.Context) (pilotSSH, func(), error) {
			if f.lost && !recoverable {
				return nil, nil, errors.New("mock offline")
			}
			f.lost = false
			return f, func() { f.calls = append(f.calls, "disconnect") }, nil
		})
		if e == nil || result != nil || !strings.Contains(strings.Join(f.calls, ","), ",start") || strings.Contains(e.Error(), "fake-only") {
			t.Fatalf("missing safe failure %v %v", f.calls, e)
		}
		if recoverable {
			if f.rules || f.armed || len(f.files) != 0 || strings.Contains(e.Error(), "откат не подтверждён") {
				t.Fatalf("cleanup failed: %v %v", f.calls, e)
			}
		} else if !f.rules || !f.armed || !strings.Contains(e.Error(), "откат не подтверждён") {
			t.Fatalf("lost connection reported as clean or watchdog disarmed: %v %v", f.calls, e)
		}
	}
}
