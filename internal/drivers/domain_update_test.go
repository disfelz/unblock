package drivers_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/disfelz/unblock/internal/drivers"
)

func TestDomainUpdateTransaction(t *testing.T) {
	shell := os.Getenv("UNBLOCK_TEST_SH")
	if shell == "" {
		shell, _ = exec.LookPath("sh")
	}
	if shell == "" {
		t.Skip("POSIX shell unavailable")
	}
	for _, tc := range []struct {
		name             string
		hot, fail, stale bool
	}{
		{"ipset-swap", true, false, false}, {"ipset-dns-restart-rollback", true, true, false},
		{"ipset-stale-domain", true, false, true},
		{"classic-restart", false, false, false}, {"classic-restart-rollback", false, true, false},
		{"classic-stale-domain", false, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			base := filepath.ToSlash(dir)
			dnsDir := ""
			if tc.hot {
				dnsDir = base + "/dns"
			}
			stage := base + "/stage"
			for _, d := range []string{"stage", "dns"} {
				if err := os.Mkdir(filepath.Join(dir, d), 0700); err != nil {
					t.Fatal(err)
				}
			}
			write := func(name, contents string) {
				t.Helper()
				if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0700); err != nil {
					t.Fatal(err)
				}
			}
			for name, old := range map[string]string{"permanent.json": "old metadata\n", "domains.txt": "old.example\n"} {
				write(name, old)
			}
			write("stage/permanent.json.expected", "old metadata\n")
			write("stage/permanent.json.new", "new metadata\n")
			write("stage/domains.txt.new", "new.example\n")
			write("stage/domain-source.name", "domains.txt\n")
			write("stage/domain-source.expected", "old.example\n")
			if tc.stale {
				write("domains.txt", "external.example\n")
			}
			write("verify.sh", "#!/bin/sh\nprintf 'service_running=1\\ndirect_https_ok=1\\n'\n")
			if tc.fail {
				write("fail", "")
			}
			if tc.hot {
				write("boot_id", "boot-fixture\n")
				write("ipset-owned", "boot-fixture\n")
				write("dnsmasq-owned", "boot-fixture\n")
				write("dnsmasq-unblock.conf", "old DNS\n")
				write("dns/unblock.conf", "old DNS\n")
				write("ipset-static.restore", "old restore\n")
				write("set-main", "old static and dynamic entries\n")
				write("stage/dnsmasq-unblock.conf.new", "new DNS\n")
				write("stage/ipset-static.restore.new", "create unblock hash:net family inet hashsize 1024 maxelem 65536 timeout 86400 -exist\nadd unblock 192.0.2.0/24 timeout 0 -exist\n")
				write("dnsmasq-init", "#!/bin/sh\n[ \"$1\" = restart ] || exit 1\necho dns-restart >> trace\nif [ -e fail ] && grep -q '^new' dns/unblock.conf; then exit 1; fi\n")
			} else {
				write("config.json", "old config\n")
				write("stage/config.json.expected", "old config\n")
				write("stage/config.json.new", "new config\n")
				write("sing-box", "#!/bin/sh\n[ \"$1\" = check ] && [ \"$GOMEMLIMIT/$GOGC\" = 48MiB/25 ] && grep -q '^new' \"$3\" || exit 1\necho check >> trace\n")
				write("stop.sh", "#!/bin/sh\necho stop >> trace\n")
				write("start.sh", "#!/bin/sh\necho start >> trace\nif [ -e fail ] && grep -q '^new' config.json; then exit 1; fi\n")
			}
			script := drivers.DomainUpdateScript(base, stage, base+"/sing-box", dnsDir, 385)
			replace := strings.NewReplacer("/tmp/unblock-start.lock", `"$BASE/start.lock"`, "/proc/sys/kernel/random/boot_id", `"$BASE/boot_id"`, "/etc/init.d/dnsmasq", `"$BASE/dnsmasq-init"`)
			script = replace.Replace(script)
			cmd := exec.Command(shell, "-n")
			cmd.Stdin = strings.NewReader(script)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("sh -n: %v: %s", err, out)
			}
			cmd = exec.Command(shell)
			cmd.Dir = dir
			cmd.Stdin = strings.NewReader(domainUpdateMocks + script)
			out, err := cmd.CombinedOutput()
			if tc.stale {
				if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != 81 {
					t.Fatalf("expected stale refusal 81: %v: %s", err, out)
				}
				raw, err := os.ReadFile(filepath.Join(dir, "domains.txt"))
				if err != nil || string(raw) != "external.example\n" {
					t.Fatalf("external list overwritten: %q, %v", raw, err)
				}
				if _, err := os.Stat(filepath.Join(dir, "trace")); !os.IsNotExist(err) {
					t.Fatalf("unexpected service changes: %v", err)
				}
				if _, err := os.Stat(filepath.Join(dir, "stage")); !os.IsNotExist(err) {
					t.Fatalf("stage was not removed: %v", err)
				}
				return
			}
			if tc.fail {
				if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != 84 {
					t.Fatalf("expected rollback status 84: %v: %s", err, out)
				}
			} else if err != nil || !strings.Contains(string(out), "service_running=1") {
				t.Fatalf("update failed: %v: %s", err, out)
			}
			read := func(name string) string {
				t.Helper()
				raw, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				return string(raw)
			}
			if _, err := os.Stat(filepath.Join(dir, "stage")); !os.IsNotExist(err) {
				t.Fatalf("transaction files left: %v", err)
			}
			prefix := "new"
			if tc.fail {
				prefix = "old"
			}
			if read("permanent.json") != prefix+" metadata\n" || read("domains.txt") != prefix+".example\n" {
				t.Fatal("wrong installation state")
			}
			if tc.hot {
				if read("dns/unblock.conf") != prefix+" DNS\n" || read("dnsmasq-unblock.conf") != prefix+" DNS\n" {
					t.Fatal("wrong dnsmasq state")
				}
				wantTrace := "swap\ndns-restart\ndestroy\n"
				wantSet := "add unblock_new 192.0.2.0/24 timeout 0 -exist\n"
				if tc.fail {
					wantTrace = "swap\ndns-restart\nswap\ndestroy\ndns-restart\n"
					wantSet = "old static and dynamic entries\n"
				}
				if read("set-main") != wantSet || read("trace") != wantTrace {
					t.Fatalf("wrong ipset trace: %q, set %q", read("trace"), read("set-main"))
				}
				if _, err := os.Stat(filepath.Join(dir, "set-new")); !os.IsNotExist(err) {
					t.Fatalf("temporary set left: %v", err)
				}
			} else {
				wantTrace := "check\nstop\nstart\n"
				if tc.fail {
					wantTrace += "stop\nstart\n"
				}
				if read("config.json") != prefix+" config\n" || read("trace") != wantTrace {
					t.Fatalf("wrong classic state: %q", read("trace"))
				}
			}
		})
	}
}

const domainUpdateMocks = `
flock() { return 0; }
dnsmasq() { [ "$1" = --test ]; }
ipset() {
 case "$1/${2:-}" in
  list/-n) [ "$3" = unblock ] && [ -f set-main ] ;;
  list/-t) [ "$3" = unblock ] && printf 'Header: family inet hashsize 1024 maxelem 65536 timeout 86400\n' ;;
  create/unblock_new)
   [ "$*" = 'create unblock_new hash:net family inet hashsize 1024 maxelem 65536 timeout 86400' ] && [ ! -e set-new ] && : > set-new ;;
  restore/) cat > set-new ;;
  swap/unblock_new)
   [ "$3" = unblock ] && mv set-main set-swap && mv set-new set-main && mv set-swap set-new && echo swap >> trace ;;
  destroy/unblock_new) rm set-new && echo destroy >> trace ;;
  *) return 1 ;;
 esac
}
`
