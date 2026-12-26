package app

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/disfelz/unblock/internal/domains"
	"github.com/disfelz/unblock/internal/orchestrator"
	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
)

func TestDPAPIRestart(t *testing.T) {
	root := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{"create", "reopen", "verify"} {
		cmd := exec.Command(exe, "-test.run=^TestCatalogHelper$")
		cmd.Env = append(os.Environ(), "UNBLOCK_TEST_PHASE="+phase, "UNBLOCK_TEST_DIRECTORY="+root)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", phase, err, output)
		}
	}
}
func TestCatalogHelper(t *testing.T) {
	phase := os.Getenv("UNBLOCK_TEST_PHASE")
	if phase == "" {
		t.Skip("child process only")
	}
	root := os.Getenv("UNBLOCK_TEST_DIRECTORY")
	if !filepath.IsAbs(root) {
		t.Fatal("missing test root")
	}
	a := &App{ctx: t.Context(), library: newRepo(root), domainStore: domains.NewStore(filepath.Join(root, "domains.txt"))}
	if phase == "create" {
		report, err := a.ImportProfiles(sample+"\n"+strings.Replace(sample, "synthetic-secret", "synthetic-second", 1)+"\n"+strings.Replace(sample, "synthetic-secret", "third", 1), "", "")
		if err != nil || report.Added != 3 {
			t.Fatal(err)
		}
		view, err := a.Library()
		if err != nil || len(view.Servers) != 3 || view.Servers[0].Session {
			t.Fatal("DPAPI unavailable", err)
		}
		for i := range 2 {
			key := sha256.Sum256([]byte{byte(i)})
			cfg := transport.Config{Host: "192.168.10.1", Port: 22, Username: "root", Password: "synthetic-pass", Remember: i == 1, Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(key[:])}
			result := &orchestrator.InspectionResult{Passport: &probe.DevicePassport{IsRoot: true, Model: "Fixture", FirmwareVersion: "test"}}
			if err = a.library.saveInspection(cfg, result); err != nil {
				t.Fatal(err)
			}
			v, err := a.Library()
			if err != nil {
				t.Fatal(err)
			}
			if err = a.SaveSettings(Settings{RouterID: v.Active, Profile: view.Servers[i].ID, Preset: "global", Pilot: "192.168.10.3"}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err = a.ReplaceDomains("medal.tv\napi.medal.tv\ncdn.medal.tv"); err != nil {
			t.Fatal(err)
		}
		return
	}
	v, err := a.Library()
	if err != nil || len(v.Routers) != 2 || v.Active != v.Routers[1].ID || v.Routers[1].Pilot != "192.168.10.3" || v.Routers[1].Preset != "global" {
		t.Fatal("router mismatch", err)
	}
	list, err := a.GetDomains()
	if err != nil || len(list) != 3 || !slices.Contains(list, "cdn.medal.tv") {
		t.Fatal("domains lost", err)
	}
	if _, err = a.resolve(v.Routers[0].config()); err == nil {
		t.Fatal("password returned for unrelated host key")
	}
	if phase == "reopen" {
		if len(v.Servers) != 3 || v.Selected == "" || v.Routers[1].Profile != v.Selected || v.Routers[0].Profile == v.Selected {
			t.Fatal("wrong selection")
		}
		cfg, err := a.resolve(v.Routers[1].config())
		if err != nil || cfg.Password != "synthetic-pass" {
			t.Fatal("missing remembered password", err)
		}
		cfg.Password = ""
		cfg.Fingerprint = v.Routers[0].Fingerprint
		if _, err = a.resolve(cfg); err == nil {
			t.Fatal("password reused after key changed")
		}
		if _, err = a.profileRaw(v.Selected); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(root, "catalog.json")
		for _, p := range []string{path, path + ".bak"} {
			data, err := os.ReadFile(p)
			if err != nil || strings.Contains(string(data), "synthetic-") || strings.Contains(string(data), "trojan://") {
				t.Fatal("plaintext in catalog", err)
			}
		}
		if err = a.ForgetPassword(v.Active); err != nil {
			t.Fatal(err)
		}
		if err = a.DeleteProfile(v.Selected); err != nil {
			t.Fatal(err)
		}
		return
	}
	if len(v.Servers) != 2 || v.Selected != "" || v.Routers[1].Profile != "" || v.Routers[1].Remembered {
		t.Fatal("delete or forget failed")
	}
	for _, suffix := range []string{"", ".bak"} {
		c, err := readCatalog(filepath.Join(root, "catalog.json"+suffix))
		if err != nil || len(c.Passwords) != 0 || len(c.Profiles) != 2 {
			t.Fatal("secret retained in backup", err)
		}
	}
}
func TestLegacyDPAPI(t *testing.T) {
	a := fixture(t)
	write := func(dir, id, label, text string) {
		path := filepath.Join(a.library.root, dir)
		if err := os.MkdirAll(path, 0700); err != nil {
			t.Fatal(err)
		}
		blob, err := dpapi([]byte(text), label, true)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(filepath.Join(path, id+".dpapi"), blob, 0600); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := json.Marshal(savedProfile{"Old", "vless://11111111-2222-4333-8444-555555555555@edge.example:443?security=tls&type=tcp#demo"})
	write("VlessProfiles-v1", randomID(), "UNBLOCK.VLESS.DPAPI.v1", string(raw))
	report, err := a.ImportLegacyProfiles()
	if err != nil || report.Added != 1 {
		t.Fatal("legacy profile import", err, report.Rejected)
	}
	report, err = a.ImportLegacyProfiles()
	if err != nil || report.Duplicates != 1 {
		t.Fatal("legacy file lost", err)
	}
	r := Router{Host: "192.168.1.1", Port: 22, Username: "root", Fingerprint: "SHA256:" + strings.Repeat("A", 43)}
	id := fmt.Sprintf("%X", sha256.Sum256([]byte(r.label())))
	write("RouterSecrets-v1", id, "UNBLOCK.SSH.DPAPI.v1", "demo-pass")
	pw, err := a.library.legacy("RouterSecrets-v1", id, "UNBLOCK.SSH.DPAPI.v1")
	if err != nil || pw != "demo-pass" {
		t.Fatal("legacy password unavailable")
	}
	if _, err = a.library.legacy("RouterSecrets-v1", id, "wrong"); err == nil {
		t.Fatal("wrong entropy accepted")
	}
}
