package drivers_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/disfelz/unblock/internal/drivers"
)

func TestUninstallOwnership(t *testing.T) {
	shell := os.Getenv("UNBLOCK_TEST_SH")
	if shell == "" {
		shell, _ = exec.LookPath("sh")
	}
	if shell == "" {
		t.Skip("POSIX shell unavailable")
	}
	for _, foreign := range []string{"", ".recovery", "client.bak", "../lease"} {
		t.Run(filepath.Base(foreign), func(t *testing.T) {
			dir := t.TempDir()
			base := filepath.Join(dir, "installation")
			if err := os.Mkdir(base, 0700); err != nil {
				t.Fatal(err)
			}
			files := []string{"permanent.json", "uninstall.sh", "sing-box.gz", "config.json", "rules-owned", "dnsmasq-owned"}
			if foreign != "" {
				files = append(files, foreign)
			}
			for _, f := range files {
				if err := os.WriteFile(filepath.Join(base, f), []byte("#!/bin/sh\nexit 0\n"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			guard := strings.ReplaceAll(drivers.UninstallGuard, "/tmp/unblock-lease-v1", "./lease")
			cmd := exec.Command(shell)
			cmd.Dir = dir
			cmd.Stdin = strings.NewReader("set -eu\nflock() { return 0; }\nBASE=installation\n" + guard + drivers.RemoveInstallationFiles)
			out, err := cmd.CombinedOutput()
			if foreign == "" {
				if err != nil {
					t.Fatalf("uninstall: %v %s", err, out)
				}
				if _, err := os.Stat(base); !os.IsNotExist(err) {
					t.Fatal("owned files retained")
				}
				return
			}
			if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != 81 {
				t.Fatalf("expected refusal: %v %s", err, out)
			}
			for _, f := range files {
				if _, err := os.Stat(filepath.Join(base, f)); err != nil {
					t.Fatalf("file lost: %s", f)
				}
			}
		})
	}
}
