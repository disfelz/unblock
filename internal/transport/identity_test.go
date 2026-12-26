package transport

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOldKeyReference(t *testing.T) {
	p := filepath.Join(t.TempDir(), "known_routers.json")
	fp := "SHA256:" + strings.Repeat("A", 43)
	b := "{\"192.168.10.1\":{\"fingerprint\":\"" + fp + "\",\"legacy_rsa\":true}}"
	if err := os.WriteFile(p, []byte(b), 0600); err != nil {
		t.Fatal(err)
	}
	if previousFingerprint(p, "192.168.10.1") != fp || previousFingerprint(p, "192.168.10.2") != "" {
		t.Fatal("incorrect reference key")
	}
	if err := os.WriteFile(p, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if previousFingerprint(p, "192.168.10.1") != "" {
		t.Fatal("invalid catalog accepted")
	}
}
