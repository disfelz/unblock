package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/disfelz/unblock/internal/releaseauth"
	"golang.org/x/crypto/nacl/box"
)

func TestSealedEnrollment(t *testing.T) {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	result, err := enroll("offline", encoding.EncodeToString(pub[:]), "test", true)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Public) != 3 || len(result.Encrypted) != 2 {
		t.Fatal("unexpected output")
	}
	report, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range result.Encrypted {
		ciphertext, err := encoding.DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		data, ok := box.OpenAnonymous(nil, ciphertext, pub, priv)
		if !ok || strings.Contains(string(report), string(data)) {
			t.Fatal("invalid secret envelope")
		}
		raw, err := encoding.DecodeString(string(data))
		if err != nil {
			t.Fatal("invalid key encoding")
		}
		t.Setenv(name, string(data))
		switch name {
		case "OTA_ED25519_SEED":
			k := ed25519.NewKeyFromSeed(raw)
			if result.Public["OTA_PUBLIC_KEYS"] != encoding.EncodeToString(k.Public().(ed25519.PublicKey)) {
				t.Fatal("key mismatch")
			}
		case "WINDOWS_SIGNING_KEY":
			der, err := encoding.DecodeString(result.Public["WINDOWS_SIGNING_CERT"])
			if err != nil {
				t.Fatal(err)
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil || releaseauth.Fingerprint(cert) != result.Public["WINDOWS_SIGNER_PINS"] {
				t.Fatal("wrong cert")
			}
			if _, err = x509.ParsePKCS8PrivateKey(raw); err != nil {
				t.Fatal("wrong signing key")
			}
		default:
			t.Fatal("unexpected secret")
		}
	}

	if runtime.GOOS == "windows" {
		t.Chdir(t.TempDir())
		for name, value := range result.Public {
			t.Setenv(name, value)
		}
		if err := os.MkdirAll(filepath.Join("build", "bin"), 0700); err != nil {
			t.Fatal(err)
		}
		exe, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(exe)
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range []string{"UNBLOCK.exe", "unblock-cli.exe"} {
			if err := os.WriteFile(filepath.Join("build", "bin", file), raw, 0700); err != nil {
				t.Fatal(err)
			}
		}
		if err := signWindows(); err != nil {
			t.Fatal(err)
		}
		for _, file := range []string{"UNBLOCK.exe", "unblock-cli.exe"} {
			if err := releaseauth.Verify(filepath.Join("build", "bin", file), result.Public["WINDOWS_SIGNER_PINS"]); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestIndependentOTAEnrollment(t *testing.T) {
	pub, priv, err := box.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	result, err := enroll("offline", encoding.EncodeToString(pub[:]), "test", false)
	if err != nil || len(result.Public) != 1 || len(result.Encrypted) != 1 {
		t.Fatal("must only enroll Ed25519")
	}
	ct, err := encoding.DecodeString(result.Encrypted["OTA_ED25519_SEED"])
	if err != nil {
		t.Fatal(err)
	}
	b, ok := box.OpenAnonymous(nil, ct, pub, priv)
	if !ok {
		t.Fatal("cannot read test envelope")
	}
	seed, err := encoding.DecodeString(string(b))
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatal("wrong seed")
	}
	want := encoding.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	if result.Public["OTA_PUBLIC_KEYS"] != want {
		t.Fatal("wrong verification key")
	}
}
