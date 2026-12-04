package orchestrator

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/disfelz/unblock/internal/artifacts"
	"github.com/disfelz/unblock/internal/backup"
	"github.com/disfelz/unblock/internal/drivers"
	"github.com/disfelz/unblock/internal/drivers/miwifi"
	"github.com/disfelz/unblock/internal/engines/singbox"
	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
)

type lockRecoveryFixture struct {
	*routerFixture
	holders     string
	signalCount int
}

func (f *lockRecoveryFixture) Run(ctx context.Context, cmd string, input io.Reader) (*transport.ExecResult, error) {
	if strings.Contains(cmd, `kill -TERM "$pid"`) {
		if !strings.Contains(cmd, "pid=27334\nexpected_start=1771\n") || !strings.Contains(cmd, "192.168.31.22") {
			return &transport.ExecResult{ExitCode: 51}, nil
		}
		f.signalCount++
		f.holders = ""
		return &transport.ExecResult{}, nil
	}
	r, err := f.routerFixture.Run(ctx, cmd, input)
	if err == nil && cmd == "sh -s" && len(f.files) > 0 {
		r.Stdout = strings.Replace(r.Stdout, "===END===", "===PILOT_STATE===\n1\n===PILOT_LOCK_HOLDERS===\n"+f.holders+"\n===END===", 1)
	}
	return r, err
}

func TestLockedRecoveryRequiresExactLogProcessAndOwnedPilot(t *testing.T) {
	for _, tc := range []struct {
		name, holders, pilot string
		want                 bool
	}{
		{"exact", "27334 log_reader 1771", "192.168.31.22", true},
		{"other PID", "27335 log_reader 1771", "192.168.31.22", false},
		{"engine", "27334 sing_box 1771", "192.168.31.22", false},
		{"unidentified birth", "27334 log_reader", "192.168.31.22", false},
		{"multiple", "27334 log_reader 1771\n27335 unknown 1772", "192.168.31.22", false},
		{"other client", "27334 log_reader 1771", "192.168.31.24", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &lockRecoveryFixture{routerFixture: &routerFixture{files: map[string][]byte{}}, holders: tc.holders}
			p, err := probe.Parse("192.168.31.1", passportResponse)
			if err != nil {
				t.Fatal(err)
			}
			dir, err := backup.Create(t.Context(), t.TempDir(), f, p)
			if err != nil {
				t.Fatal(err)
			}
			record := owner{Nonce: "0123456789abcdef0123456789abcdef", Base: "/data/unblock", Pilot: "192.168.31.22", Firewall: "iptables", Strategy: artifacts.PersistentGzip, Upstream: "198.51.100.4", Port: 7893}
			marker, err := json.Marshal(record)
			if err != nil {
				t.Fatal(err)
			}
			f.files[drivers.LeaseDir+"/owner.json"] = marker
			f.files["/data/unblock/owner.json"] = marker
			f.rules = true
			o := New(drivers.NewRegistry(miwifi.New()), singbox.New(), singbox.Upstream, nil)
			res, err := o.recoverLockedPilot(t.Context(), f, p.Host, 27334, tc.pilot, dir)
			if tc.want {
				if err != nil || !res.Clean || f.signalCount != 1 || f.rules {
					t.Fatalf("recovery: %+v %v, signals=%d", res, err, f.signalCount)
				}
			} else if err == nil || f.signalCount != 0 || !f.rules {
				t.Fatalf("unsafe recovery: %+v %v, signals=%d", res, err, f.signalCount)
			}
		})
	}
}
