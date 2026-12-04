package backup

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
)

type fixture struct{}

func (fixture) ReadFile(_ context.Context, path string, _ int) ([]byte, error) {
	if filepath.Base(path) == "firewall.user" {
		return nil, transport.ErrFileMissing
	}
	return []byte("config interface 'lan'\n option ipaddr '192.168.31.1'\n option password 'secret-pass'\n option private_key 'secret-key'\n"), nil
}
func (fixture) Run(context.Context, string, io.Reader) (*transport.ExecResult, error) {
	return &transport.ExecResult{Stdout: "default via 192.168.31.1 dev eth0\n-A INPUT -m comment --comment \"trojan://secret-uri@example.test\"\n"}, nil
}
func TestSnapshotIsRedacted(t *testing.T) {
	p := &probe.DevicePassport{Host: "192.168.31.1", Model: "RA72", OSType: probe.OSMiWiFiStock, FirmwareVersion: "1.0.122", Firewall: probe.FirewallIptables}
	dir, err := Create(t.Context(), t.TempDir(), fixture{}, p)
	if err != nil {
		t.Fatal(err)
	}
	metaBytes, err := os.ReadFile(filepath.Join(dir, "meta.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m metadata
	if err := json.Unmarshal(metaBytes, &m); err != nil || len(m.Files) != 6 || m.Model != "RA72" {
		t.Fatalf("metadata: %+v %v", m, err)
	}
	for file, digest := range m.Files {
		data, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != digest || strings.Contains(string(data), "secret-") {
			t.Fatalf("snapshot %s is missing, unverified or leaks secrets", file)
		}
		if file == "network" && !strings.Contains(string(data), "192.168.31.1") {
			t.Fatal("safe addressing was lost")
		}
	}
}
