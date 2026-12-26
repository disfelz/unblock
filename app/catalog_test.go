package app

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/disfelz/unblock/internal/orchestrator"
	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
)

const sample = "trojan://synthetic-secret@edge.example:443#North%20One"

func fixture(t *testing.T) *App {
	t.Helper()
	return &App{ctx: t.Context(), library: newRepo(t.TempDir())}
}
func TestCatalogSession(t *testing.T) {
	a := fixture(t)
	a.library.crypt = func([]byte, string, bool) ([]byte, error) { return nil, errLocked }
	report, err := a.ImportProfiles(sample+"\ninvalid://synthetic-secret\n"+strings.Replace(sample, "North%20One", "second", 1)+"\n"+strings.Replace(sample, "synthetic-secret", "other", 1), "", "")
	if err != nil || report.Added != 2 || report.Duplicates != 1 || len(report.Rejected) != 1 || strings.Contains(report.Rejected[0], "synthetic-secret") {
		t.Fatalf("invalid mixed import: %v", err)
	}
	v, err := a.Library()
	if err != nil || v.Selected != "" || len(v.Servers) != 2 || v.Servers[0].Name != "North One" || !v.Servers[0].Session {
		t.Fatal("missing session data", err)
	}
	id := v.Servers[0].ID
	before, err := a.profileRaw(id)
	if err != nil || before == "" {
		t.Fatal(err)
	}
	if _, err = a.ImportProfiles("", "Renamed", id); err != nil {
		t.Fatal(err)
	}
	if raw, err := a.profileRaw(id); err != nil || raw != before {
		t.Fatal("rename lost original")
	}
	if _, err = a.ImportProfiles(strings.Repeat("x", 1<<20+1), "", ""); err == nil {
		t.Fatal("oversize import accepted")
	}
	if _, err = a.ImportProfiles(strings.Repeat("x\n", 257), "", ""); err == nil {
		t.Fatal("too many lines accepted")
	}
	if err = a.SaveSettings(Settings{Profile: id}); err != nil {
		t.Fatal(err)
	}
	if selected, e := a.Library(); e != nil || selected.Active != "" || selected.Selected != id {
		t.Fatal("selection without router lost", e)
	}
	if err = a.DeleteProfile(id); err != nil {
		t.Fatal(err)
	}
	v, err = a.Library()
	if err != nil || len(v.Servers) != 1 || v.Selected != "" {
		t.Fatal("delete did not clear references", err)
	}
	if _, ok := a.library.session[id+"|server"]; ok {
		t.Fatal("forgotten secret retained in session")
	}
	path := filepath.Join(a.library.root, "catalog.json")
	for _, file := range []string{path, path + ".bak"} {
		b, err := os.ReadFile(file)
		if err != nil || strings.Contains(string(b), "synthetic-secret") || strings.Contains(string(b), "trojan://") {
			t.Fatal("secret on disk", err)
		}
	}
	other := newRepo(a.library.root)
	w, err := other.list()
	if err != nil || len(w.Servers) != 0 {
		t.Fatal("session secret survived restart", err)
	}
	if err = a.DeleteProfile(v.Servers[0].ID); err != nil {
		t.Fatal(err)
	}
	if _, err = other.importBatch([]savedProfile{{Link: sample}}, ""); !errors.Is(err, errChanged) {
		t.Fatal("stale writer accepted", err)
	}
}
func TestCatalogRecoveryAndLock(t *testing.T) {
	a := fixture(t)
	if _, err := a.ImportProfiles(sample, "", ""); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(a.library.root, "catalog.json")
	if err := os.WriteFile(path, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	v, err := a.Library()
	if err != nil || len(v.Servers) != 1 || v.Warning == "" {
		t.Fatal("missing recovered copy", err)
	}
	f, err := os.OpenFile(path+".lock", os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if ok, err := transport.LockCatalog(f); err != nil || !ok {
		t.Fatal(err)
	}
	if _, err = a.Library(); err == nil {
		t.Fatal("parallel read while locked")
	}
	f.Close()
	if err = os.WriteFile(path+".bak", []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = a.Library(); !errors.Is(err, errCatalog) {
		t.Fatal("broken backup accepted")
	}
	if _, err = a.ImportProfiles(sample, "", ""); !errors.Is(err, errCatalog) {
		t.Fatal("corrupt store silently reset")
	}
	if !a.reserveUpdate() {
		t.Fatal("could not reserve")
	}
	defer a.releaseUpdate()
	if _, err = a.Library(); !errors.Is(err, errBusy) {
		t.Fatal("allowed access during update")
	}
}
func TestCatalogViewHidesSecrets(t *testing.T) {
	a := fixture(t)
	if _, err := a.ImportProfiles(sample, "", ""); err != nil {
		t.Fatal(err)
	}
	v, err := a.Library()
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(v)
	if err != nil || strings.Contains(string(data), "synthetic-secret") || strings.Contains(string(data), "trojan://") {
		t.Fatal("secret in bridge response")
	}
}

func TestForgetSessionAndBackup(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		a := fixture(t)
		a.library.crypt = func([]byte, string, bool) ([]byte, error) { return nil, errLocked }
		cfg := transport.Config{Host: "192.168.10.1", Port: 22, Username: "root", Fingerprint: "SHA256:" + strings.Repeat("A", 43), Password: "session-only", Remember: !legacy, UseLegacy: legacy}
		if err := a.library.saveInspection(cfg, &orchestrator.InspectionResult{Passport: &probe.DevicePassport{IsRoot: true}}); err != nil {
			t.Fatal(err)
		}
		v, err := a.Library()
		if err != nil || !v.Routers[0].Remembered || !v.Routers[0].Session {
			t.Fatal("missing session", err)
		}
		r := v.Routers[0]
		if resolved, e := a.resolve(r.config()); e != nil || resolved.Password != cfg.Password {
			t.Fatal("could not use session")
		}
		if err = a.ForgetPassword(r.ID); err != nil {
			t.Fatal(err)
		}
		if len(a.library.session) != 0 {
			t.Fatal("remembered session after forget")
		}
		if _, err = a.resolve(r.config()); err == nil {
			t.Fatal("resolved forgotten password")
		}
		for _, suffix := range []string{"", ".bak"} {
			c, e := readCatalog(filepath.Join(a.library.root, "catalog.json"+suffix))
			if e != nil || len(c.Passwords) != 0 {
				t.Fatal("password marker in snapshot", e)
			}
		}
	}
}

func TestNewerCatalogCannotBeReplacedByOldBackup(t *testing.T) {
	a := fixture(t)
	if _, err := a.ImportProfiles(sample, "", ""); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(a.library.root, "catalog.json")
	c, err := readCatalog(path)
	if err != nil {
		t.Fatal(err)
	}
	c.Version = 2
	data, _ := json.Marshal(c)
	encoded, _ := json.Marshal(snapshot{data, fmt.Sprintf("%x", sha256.Sum256(data))})
	if err = atomicSave(path, encoded); err != nil {
		t.Fatal(err)
	}
	if _, err = a.Library(); !errors.Is(err, errVersion) {
		t.Fatal("future catalog lost", err)
	}
	if _, err = a.ImportProfiles(sample, "", ""); !errors.Is(err, errVersion) {
		t.Fatal("future catalog overwritten", err)
	}
}
