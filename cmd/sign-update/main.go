// Command sign-update signs the OTA-only archive in protected CI.
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"github.com/disfelz/unblock/internal/updater"
	"github.com/disfelz/unblock/internal/version"
	"log"
	"os"
	"strings"
)

func main() {
	if os.Getenv("GITHUB_REF_NAME") != "v"+version.Current {
		log.Fatal("tag does not match internal/version")
	}
	seed, e := base64.StdEncoding.DecodeString(os.Getenv("OTA_ED25519_SEED"))
	if e != nil || len(seed) != ed25519.SeedSize {
		log.Fatal("missing or malformed OTA seed")
	}
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	matched := false
	for _, s := range strings.Split(os.Getenv("OTA_PUBLIC_KEYS"), ",") {
		public, e := base64.StdEncoding.DecodeString(s)
		if e != nil || len(public) != ed25519.PublicKeySize {
			log.Fatal("invalid OTA public key")
		}
		matched = matched || bytes.Equal(public, key.Public().(ed25519.PublicKey))
	}
	if !matched {
		log.Fatal("signing key is not trusted by the release build")
	}
	if len(os.Args) == 2 && os.Args[1] == "--verify-key" {
		challenge := []byte("UNBLOCK: key check only, no release authorization " + os.Getenv("GITHUB_SHA"))
		if !ed25519.Verify(key.Public().(ed25519.PublicKey), challenge, ed25519.Sign(key, challenge)) {
			log.Fatal("OTA signing failed")
		}
		fmt.Println("Verified Ed25519 signing against release public key")
		return
	}
	if len(os.Args) != 1 {
		log.Fatal("unexpected argument")
	}
	archive, e := os.ReadFile(updater.Asset)
	if e != nil {
		log.Fatal(e)
	}
	data, e := updater.Sign(version.Current, archive, key)
	if e != nil {
		log.Fatal(e)
	}
	if e = os.WriteFile(updater.Metadata, data, 0644); e != nil {
		log.Fatal(e)
	}
}
