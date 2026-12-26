// Package updater handles only signed Windows desktop updates.
package updater

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	Asset      = "UNBLOCK-update-windows-amd64.zip"
	Metadata   = "UNBLOCK-update.json"
	maxSize    = 128 << 20
	binaryName = "UNBLOCK.exe"
)

// Injected by release CI. Empty in developer builds. Accept overlapping
// current,next public keys for a staged rotation.
var publicKeys string

// Empty selects the system Authenticode policy on Windows. Project builds
// explicitly pin a private publisher certificate for application-only trust.
var projectSigners string

func ProjectSigned() bool { return projectSigners != "" }

func Trusted() bool { return len(keys()) > 0 }
func keys() []ed25519.PublicKey {
	var list []ed25519.PublicKey
	for _, s := range strings.Split(publicKeys, ",") {
		k, e := base64.StdEncoding.DecodeString(s)
		if e != nil || len(k) != ed25519.PublicKeySize {
			return nil
		}
		list = append(list, k)
	}
	return list
}

var invalid = errors.New("Подпись, версия или содержимое обновления не прошли проверку.")
var pattern = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})(?:-(beta|rc)\.(0|[1-9][0-9]{0,8}))?$`)

// Supported release tags are vX.Y.Z, vX.Y.Z-beta.N and vX.Y.Z-rc.N.
func parse(s string) (v [5]int, ok bool) {
	m := pattern.FindStringSubmatch(s)
	if m == nil {
		return v, false
	}
	for i := range v {
		v[i], _ = strconv.Atoi(m[i+1])
	}
	v[3] = map[string]int{"beta": 0, "rc": 1, "": 2}[m[4]]
	return v, true
}
func newer(candidate, current string, preview bool) bool {
	a, ok := parse(candidate)
	b, known := parse(current)
	if !ok || !known || !preview && a[3] != 2 {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return false
}

type Manifest struct {
	Version string `json:"version"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	Asset   string `json:"asset"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256"`
	Issued  int64  `json:"issued"`
}
type envelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// Sign is used by cmd/sign-update in a protected CI environment.
func Sign(version string, archive []byte, private ed25519.PrivateKey) ([]byte, error) {
	if _, ok := parse(version); !ok || len(private) != ed25519.PrivateKeySize || len(archive) > maxSize {
		return nil, invalid
	}
	if err := unpack(archive, io.Discard); err != nil {
		return nil, err
	}
	m := Manifest{version, "windows", "amd64", Asset, int64(len(archive)), digest(archive), time.Now().Unix()}
	data, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}
	return json.Marshal(envelope{data, ed25519.Sign(private, data)})
}
func verify(data []byte, current, expected string, preview bool) (Manifest, error) {
	var s envelope
	var m Manifest
	if len(data) > 4096 || json.Unmarshal(data, &s) != nil {
		return m, invalid
	}
	for _, k := range keys() {
		if !ed25519.Verify(k, s.Payload, s.Signature) {
			continue
		}
		now := time.Now().Unix()
		if json.Unmarshal(s.Payload, &m) != nil || m.Version != expected || !newer(m.Version, current, preview) || m.OS != "windows" || m.Arch != "amd64" || m.Asset != Asset || m.Size <= 0 || m.Size > maxSize || len(m.SHA256) != 64 || m.Issued > now+300 || m.Issued < now-180*86400 {
			return Manifest{}, invalid
		}
		return m, nil
	}
	return m, invalid
}

func unpack(data []byte, dst io.Writer) error {
	z, e := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if e != nil || len(z.File) != 1 {
		return invalid
	}
	f := z.File[0]
	if f.Name != binaryName || !f.Mode().IsRegular() || f.UncompressedSize64 == 0 || f.UncompressedSize64 > maxSize {
		return invalid
	}
	r, e := f.Open()
	if e != nil {
		return invalid
	}
	defer r.Close()
	n, e := io.Copy(dst, io.LimitReader(r, maxSize+1))
	if e != nil || n != int64(f.UncompressedSize64) {
		return fmt.Errorf("Ошибка распаковки. Проверьте свободное место и пакет обновления.")
	}
	return nil
}
func readLimited(path string, limit int64) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) > limit {
		return nil, invalid
	}
	return b, e
}
func create(path string, write func(io.Writer) error) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if e != nil {
		return e
	}
	if e = write(f); e == nil {
		e = f.Sync()
	}
	if closeErr := f.Close(); e == nil {
		e = closeErr
	}
	if e != nil {
		os.Remove(path)
	}
	return e
}
