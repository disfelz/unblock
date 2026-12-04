package orchestrator

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/disfelz/unblock/internal/backup"
	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
)

type routeFixture struct {
	route    string
	baseline string
	deleted  int
}

func (f *routeFixture) ReadFile(context.Context, string, int) ([]byte, error) {
	return nil, transport.ErrFileMissing
}
func (f *routeFixture) Run(_ context.Context, cmd string, _ io.Reader) (*transport.ExecResult, error) {
	out := ""
	switch cmd {
	case "sh -s":
		out = strings.Replace(passportResponse, "===END===", "===PILOT_NETWORK_EVIDENCE===\nrule clear\nroute "+f.route+"\nfirewall clear\n===END===", 1)
	case "ip -4 rule show":
		out = "0: from all lookup local\n"
	case "ip -4 route show table all":
		out = "192.168.31.0/24 dev br-lan\n" + f.baseline
	case "iptables-save":
		out = "*mangle\nCOMMIT\n"
	case recoverRA72Route:
		f.deleted++
		f.route = "clear"
	default:
		return &transport.ExecResult{ExitCode: 1}, nil
	}
	return &transport.ExecResult{Stdout: out}, nil
}

func TestRecoverOrphanRoute(t *testing.T) {
	for _, tc := range []struct {
		name, route, baseline string
		tampered, wantOK      bool
		deletes               int
	}{
		{"exact", "matches_pilot", "", false, true, 1},
		{"already clean", "clear", "", false, true, 0},
		{"other route", "other", "", false, false, 0},
		{"already existed", "matches_pilot", "default via 192.168.31.3 dev eth0 table 100\n", false, false, 0},
		{"changed backup", "matches_pilot", "", true, false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &routeFixture{route: tc.route, baseline: tc.baseline}
			p, err := probe.Parse("192.168.31.1", passportResponse)
			if err != nil {
				t.Fatal(err)
			}
			dir, err := backup.Create(t.Context(), t.TempDir(), f, p)
			if err != nil {
				t.Fatal(err)
			}
			if tc.tampered {
				if err := os.WriteFile(filepath.Join(dir, "ip-route.txt"), []byte("altered\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			o := &Orchestrator{}
			result, err := o.recoverOrphanRoute(t.Context(), f, p.Host, dir)
			if (err == nil) != tc.wantOK || f.deleted != tc.deletes || (tc.wantOK && !result.Clean) {
				t.Fatalf("result=%+v err=%v deletes=%d", result, err, f.deleted)
			}
		})
	}
}

func TestRecoveryShellDeletesOnlyOneExactRoute(t *testing.T) {
	shell := os.Getenv("UNBLOCK_TEST_SH")
	if shell == "" {
		shell, _ = exec.LookPath("sh")
	}
	if shell == "" {
		t.Skip("POSIX test shell unavailable")
	}
	script := strings.NewReplacer("/tmp/unblock-lease-v1", "./lease", "/tmp/unblock-pilot", "./pilot", "/tmp/unblock-bin", "./bin", "/tmp/unblock-pilot.log", "./pilot.log", "/data/unblock", "./base", "fw=$(iptables-save)", "fw=$(mock_firewall_dump)").Replace(recoverRA72Route)
	stubs := `
id() { echo 0; }
mock_firewall_dump() { printf '*mangle\nCOMMIT\n'; }
ip() {
    case "$*" in
        '-4 rule show') echo '0: from all lookup local' ;;
        '-4 route show table all') cat routes ;;
        '-4 route del local 0.0.0.0/0 dev lo table 100') echo exact-delete ;;
        *) return 1 ;;
    esac
}
`
	for _, tc := range []struct {
		routes string
		want   bool
	}{
		{"local 0.0.0.0/0 dev lo table 100 scope host\n", true},
		{"local default dev lo table 100 scope host\n", true},
		{"local default dev lo table 100 scope host\ndefault via 192.168.31.3 dev eth0 table 100\n", false},
		{"default via 192.168.31.3 dev eth0 table 100\n", false},
	} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "routes"), []byte(tc.routes), 0600); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command(shell, "-s")
		cmd.Dir = dir
		cmd.Stdin = strings.NewReader(stubs + script)
		out, err := cmd.CombinedOutput()
		if (err == nil) != tc.want || strings.Contains(string(out), "exact-delete") != tc.want {
			t.Fatalf("routes=%q result=%q err=%v", tc.routes, out, err)
		}
	}
}
