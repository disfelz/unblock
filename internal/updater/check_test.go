package updater

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVersions(t *testing.T) {
	for _, c := range []struct {
		candidate, current string
		preview, want      bool
	}{
		{"1.2.3", "1.2.3", true, false}, {"0.10.0", "0.9.9", false, true},
		{"1.0.0-beta.3", "1.0.0-rc.1", true, false}, {"0.1.0", "0.1.0-rc.1", false, true},
		{"1.0.0-rc.1", "0.2.0", false, false}, {"1.0.0-rc.10", "1.0.0-rc.2", true, true},
		{"1.0.0/../x", "0.1.0", true, false}, {"01.2.3", "0.1.0", true, false},
	} {
		if newer(c.candidate, c.current, c.preview) != c.want {
			t.Error(c)
		}
	}
}
func archive(t *testing.T, name string, mode os.FileMode, contents []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	h := zip.FileHeader{Name: name}
	h.SetMode(mode)
	f, e := w.CreateHeader(&h)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.Write(contents); e != nil {
		t.Fatal(e)
	}
	if e = w.Close(); e != nil {
		t.Fatal(e)
	}
	return b.Bytes()
}
func key(t *testing.T) ed25519.PrivateKey {
	pub, k, e := ed25519.GenerateKey(nil)
	if e != nil {
		t.Fatal(e)
	}
	old := publicKeys
	publicKeys = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { publicKeys = old })
	return k
}
func TestRejectInvalid(t *testing.T) {
	k := key(t)
	for _, name := range []string{"../UNBLOCK.exe", "/UNBLOCK.exe", "C:/UNBLOCK.exe", "x\\UNBLOCK.exe", "update.cmd"} {
		if unpack(archive(t, name, 0700, []byte("x")), io.Discard) == nil {
			t.Error(name)
		}
	}
	if unpack(archive(t, binaryName, os.ModeSymlink, []byte("x")), io.Discard) == nil {
		t.Fatal("symlink")
	}
	raw := archive(t, binaryName, 0700, []byte("ok"))
	data, e := Sign("1.0.0", raw, k)
	if e != nil {
		t.Fatal(e)
	}
	m, e := verify(data, "0.1.0", "1.0.0", false)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = verify(data, "1.0.0", "1.0.0", true); e == nil {
		t.Fatal("replay")
	}
	if _, e = verify(data, "0.1.0", "1.0.1", true); e == nil {
		t.Fatal("wrong version")
	}
	var s envelope
	json.Unmarshal(data, &s)
	s.Signature[0] ^= 1
	bad, _ := json.Marshal(s)
	if _, e = verify(bad, "0.1.0", "1.0.0", false); e == nil {
		t.Fatal("bad signature")
	}
	for _, edit := range []func(*Manifest){
		func(m *Manifest) { m.Arch = "arm64" }, func(m *Manifest) { m.OS = "linux" },
		func(m *Manifest) { m.Asset = "../x" }, func(m *Manifest) { m.Size = maxSize + 1 },
		func(m *Manifest) { m.Issued = 0 }, func(m *Manifest) { m.Issued = time.Now().Unix() + 3600 },
	} {
		x := m
		edit(&x)
		payload, _ := json.Marshal(x)
		bad, _ := json.Marshal(envelope{payload, ed25519.Sign(k, payload)})
		if _, e = verify(bad, "0.1.0", "1.0.0", false); e == nil {
			t.Fatal(x)
		}
	}
	for _, b := range [][]byte{raw[:len(raw)-1], bytes.Repeat([]byte{0}, len(raw))} {
		d := t.TempDir()
		write(t, filepath.Join(d, Metadata), data)
		write(t, filepath.Join(d, Asset), b)
		if (&Stage{dir: d, version: "1.0.0"}).prepare("0.1.0", func(string) bool { return true }) == nil {
			t.Fatal("tampered archive")
		}
	}
}
func write(t *testing.T, p string, b []byte) {
	t.Helper()
	if e := os.WriteFile(p, b, 0700); e != nil {
		t.Fatal(e)
	}
}

type mock func(*http.Request) (*http.Response, error)

func (m mock) RoundTrip(r *http.Request) (*http.Response, error) { return m(r) }
func response(code int, body string) *http.Response {
	return &http.Response{StatusCode: code, Header: http.Header{"Etag": {"cached"}}, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
}
func TestReleases(t *testing.T) {
	k := key(t)
	old := client
	t.Cleanup(func() { client = old })
	ctx := context.Background()
	for code, want := range map[int]error{0: offline, 403: limit, 429: limit, 404: missing, 500: offline} {
		client = &http.Client{Transport: mock(func(*http.Request) (*http.Response, error) {
			if code == 0 {
				return nil, errors.New("mock offline")
			}
			return response(code, ""), nil
		})}
		if _, e := Check(ctx, "0.1.0", false, &Cache{}); !errors.Is(e, want) {
			t.Fatalf("%d: %v", code, e)
		}
	}
	for _, preview := range []bool{false, true} {
		v := "1.0.0"
		if preview {
			v = "2.0.0-rc.1"
		}
		signed, e := Sign(v, archive(t, binaryName, 0700, []byte("exe")), k)
		if e != nil {
			t.Fatal(e)
		}
		client = &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) {
			if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" || r.Method != "GET" {
				t.Fatal("unexpected credentials or method")
			}
			if r.Header.Get("If-None-Match") == "cached" {
				return response(304, ""), nil
			}
			switch r.URL.String() {
			case releases + "/latest":
				return response(200, `{"tag_name":"v1.0.0"}`), nil
			case releases + "?per_page=30":
				return response(200, `[{"tag_name":"v1.0.0"},{"tag_name":"v2.0.0-rc.1","prerelease":true},{"tag_name":"v3.0.0","draft":true}]`), nil
			case download + v + "/" + Metadata:
				return response(200, string(signed)), nil
			default:
				t.Fatal("unexpected URL")
				return nil, invalid
			}
		})}
		cache := Cache{}
		for range 2 {
			c, e := Check(ctx, "0.1.0", preview, &cache)
			if e != nil || c.Version != v {
				t.Fatal(e, c)
			}
		}
		if c, e := Check(ctx, v, preview, &cache); e != nil || c != nil {
			t.Fatal(c, e)
		}
	}
	for _, s := range []string{"http://github.com/disfelz/unblock/releases/download/v1", "https://github.com.evil.example/", "https://github.com/disfelz/other", "https://user:pass@release-assets.githubusercontent.com/"} {
		u, _ := url.Parse(s)
		if allowed(u) {
			t.Fatal(s)
		}
	}
}
