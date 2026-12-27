// Helper for the protected Windows signing job. All private material is read
// from the CI process environment. Only signed binaries and public data leave it.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"github.com/disfelz/unblock/internal/releaseauth"
	"github.com/disfelz/unblock/internal/signing"
	"github.com/disfelz/unblock/internal/version"
	"golang.org/x/crypto/nacl/box"
)

var encoding = base64.StdEncoding

type enrollment struct {
	KeyID     string            `json:"key_id"`
	Tag       string            `json:"tag"`
	Public    map[string]string `json:"public"`
	Encrypted map[string]string `json:"encrypted"`
}

func seal(key *[32]byte, data []byte) (string, error) {
	plain := []byte(encoding.EncodeToString(data))
	defer clear(plain)
	sealed, err := box.SealAnonymous(nil, plain, key, rand.Reader)
	if err != nil {
		return "", err
	}
	return encoding.EncodeToString(sealed), nil
}

func enroll(id, receiver, tag string, project bool) (enrollment, error) {
	var result enrollment
	b, err := encoding.DecodeString(receiver)
	if err != nil || len(b) != 32 || id == "" {
		return result, errors.New("missing GitHub environment encryption key")
	}
	target := (*[32]byte)(b)
	pub, sk, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return result, err
	}
	defer clear(sk)
	seed := sk.Seed()
	defer clear(seed)
	encSeed, err := seal(target, seed)
	if err != nil {
		return result, err
	}
	result = enrollment{
		KeyID: id, Tag: tag, Public: map[string]string{"OTA_PUBLIC_KEYS": encoding.EncodeToString(pub)},
		Encrypted: map[string]string{"OTA_ED25519_SEED": encSeed},
	}
	// A publicly trusted Windows signing provider manages its own keys.
	if !project {
		return result, nil
	}
	k, c, err := signing.Issue("UNBLOCK project (disfelz)")
	if err != nil {
		return result, err
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return result, err
	}
	defer clear(der)
	encSigner, err := seal(target, der)
	if err != nil {
		return result, err
	}
	result.Public["WINDOWS_SIGNING_CERT"] = encoding.EncodeToString(c.Raw)
	result.Public["WINDOWS_SIGNER_PINS"] = releaseauth.Fingerprint(c)
	result.Encrypted["WINDOWS_SIGNING_KEY"] = encSigner
	return result, nil
}

func signWindows() error {
	certBytes, err := encoding.DecodeString(os.Getenv("WINDOWS_SIGNING_CERT"))
	if err != nil {
		return errors.New("invalid public certificate")
	}
	cert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		return errors.New("invalid signing certificate")
	}
	raw, err := encoding.DecodeString(os.Getenv("WINDOWS_SIGNING_KEY"))
	if err != nil {
		return errors.New("invalid signing key")
	}
	defer clear(raw)
	priv, err := x509.ParsePKCS8PrivateKey(raw)
	if err != nil {
		return errors.New("invalid signing identity")
	}
	key, ok := priv.(*rsa.PrivateKey)
	if !ok {
		return errors.New("expected RSA signing key")
	}
	for _, name := range []string{"UNBLOCK.exe", "unblock-cli.exe"} {
		src := filepath.Join("build", "bin", name)
		dst := src + ".signed"
		if err := signing.Sign(context.Background(), src, dst, key, cert); err != nil {
			return err
		}
		if err := releaseauth.Verify(dst, os.Getenv("WINDOWS_SIGNER_PINS")); err != nil {
			return err
		}
		if err := os.Rename(dst, src); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	if len(os.Args) == 4 && os.Args[1] == "verify" {
		if err := releaseauth.Verify(os.Args[2], os.Args[3]); err != nil {
			log.Fatal(err)
		}
		fmt.Println("Authenticode OK")
		return
	}
	tag := "v" + version.Current
	if len(os.Args) != 2 || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("GITHUB_REPOSITORY") != "disfelz/unblock" || os.Getenv("GITHUB_REF") != "refs/tags/"+tag {
		log.Fatal("expected the protected release job at the matching version tag")
	}
	switch os.Args[1] {
	case "enroll":
		if os.Getenv("UNBLOCK_ENROLL") != tag {
			log.Fatal("not an enrollment run")
		}
		sealed, err := enroll(os.Getenv("SIGNING_ENV_KEY_ID"), os.Getenv("SIGNING_ENV_PUBLIC_KEY"), tag, os.Getenv("WINDOWS_SIGNING_PROVIDER") == "project")
		if err != nil {
			log.Fatal(err)
		}
		b, err := json.Marshal(sealed)
		if err != nil {
			log.Fatal(err)
		}
		if err = os.WriteFile("enrollment.json", b, 0600); err != nil {
			log.Fatal(err)
		}
	case "sign":
		if err := signWindows(); err != nil {
			log.Fatal(err)
		}
	default:
		log.Fatal("expected enroll, sign or verify")
	}
}
