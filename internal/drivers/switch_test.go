package drivers_test

import (
	"github.com/disfelz/unblock/internal/drivers"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSwitchTransaction(t *testing.T) {
	shell := os.Getenv("UNBLOCK_TEST_SH")
	if shell == "" {
		shell, _ = exec.LookPath("sh")
	}
	if shell == "" {
		t.Skip("no POSIX shell")
	}
	for _, tc := range []struct {
		name string
		code int
	}{{"success", 0}, {"dns-failed", 84}, {"stale", 81}, {"bad-config", 82}, {"recovery-failed", 86}} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			base := filepath.ToSlash(dir)
			if err := os.Mkdir(filepath.Join(dir, "stage"), 0700); err != nil {
				t.Fatal(err)
			}
			write := func(name, value string) {
				if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0700); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{"permanent.json", "config.json", "rules-up.sh"} {
				write(name, "old")
				write("stage/"+name+".expected", "old")
				if name != "permanent.json" {
					write("stage/"+name+".new", "new")
				}
			}
			write("domains.txt", "medal.tv")
			write("sing-box", "#!/bin/sh\nif [ \"$1\" = version ]; then echo 'sing-box version 1.12.25'; else [ ! -e bad-config ]; fi\n")
			write("verify.sh", "#!/bin/sh\necho service_running=1\necho direct_https_ok=1\necho tunnel_https_ok=1\nif [ -e recovery-failed ] || { [ -e dns-failed ] && grep -q '^new' config.json; }; then echo dns_ok=0; else echo dns_ok=1; fi\n")
			write("start.sh", "#!/bin/sh\nexit 0\n")
			write("stop.sh", "#!/bin/sh\nexit 0\n")
			write(tc.name, "")
			if tc.name == "stale" {
				write("stage/rules-up.sh.expected", "old-other")
			}
			script := drivers.ServerSwitchScript(base, base+"/stage", base+"/sing-box", "1.12.25", 256)
			script = strings.ReplaceAll(script, "/tmp/unblock-start.lock", `"$BASE/start.lock"`)
			cmd := exec.Command(shell)
			cmd.Dir = dir
			cmd.Stdin = strings.NewReader(domainUpdateMocks + script)
			out, err := cmd.CombinedOutput()
			if cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != tc.code {
				t.Fatalf("expected %d, %v %s", tc.code, err, out)
			}
			want := "old"
			if tc.code == 0 {
				want = "new"
			}
			for file, w := range map[string]string{"domains.txt": "medal.tv", "config.json": want, "rules-up.sh": want, "permanent.json": "old"} {
				d, err := os.ReadFile(filepath.Join(dir, file))
				if err != nil || string(d) != w {
					t.Error("unexpected content", file)
				}
			}
			_, err = os.Stat(filepath.Join(dir, "stage"))
			if (tc.code == 86) != (err == nil) {
				t.Error("incorrect stage retention")
			}
		})
	}
}
