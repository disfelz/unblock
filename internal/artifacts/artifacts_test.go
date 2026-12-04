package artifacts

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/disfelz/unblock/internal/probe"
)

func blob(t *testing.T, name string, payload []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, err := range []error{
		tw.WriteHeader(&tar.Header{Name: name, Mode: 0755, Size: int64(len(payload))}),
		func() error { _, err := tw.Write(payload); return err }(),
		tw.Close(), gz.Close(),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func TestFetchAndCache(t *testing.T) {
	const member = "release/sing-box"
	payload := []byte("\x7fELF test")
	packed := blob(t, member, payload)
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Write(packed)
	}))
	defer server.Close()
	cache := t.TempDir()
	asset := Asset{URL: server.URL, Member: member, SHA256: fmt.Sprintf("%x", sha256.Sum256(packed))}
	for i := range 3 {
		if i == 2 {
			if err := os.WriteFile(filepath.Join(cache, asset.SHA256+".tar.gz"), []byte("altered"), 0600); err != nil {
				t.Fatal(err)
			}
		}
		got, err := fetch(t.Context(), server.Client(), cache, asset, false)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("artifact %d: %v", i, err)
		}
	}
	if n := requests.Load(); n != 2 {
		t.Fatalf("want two downloads, got %d", n)
	}
	asset.SHA256 = fmt.Sprintf("%064d", 0)
	if _, err := fetch(t.Context(), server.Client(), cache, asset, false); err == nil {
		t.Fatal("accepted mismatched digest")
	}
	if _, err := extract(packed, "other/sing-box"); err == nil {
		t.Fatal("accepted wrong archive member")
	}
}

func TestManifestAndCapacity(t *testing.T) {
	e, err := Load()
	if err != nil || len(e.Artifacts) != 5 {
		t.Fatalf("manifest: %v", err)
	}
	if !allowSkip {
		if _, err := Fetch(context.Background(), t.TempDir(), "linux/arm64", true); err == nil {
			t.Fatal("production permits checksum bypass")
		}
	}
}

func TestPinnedReleaseDownload(t *testing.T) {
	if os.Getenv("UNBLOCK_RELEASE_TEST") != "1" {
		t.Skip("upstream download disabled")
	}
	cache := t.TempDir()
	first, err := Fetch(t.Context(), cache, "linux/arm64", false)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Fetch(t.Context(), cache, "linux/arm64", false)
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("release cache: %v", err)
	}
}

func TestStorageStrategies(t *testing.T) {
	raw := bytes.Repeat([]byte{0}, 16<<20)
	e := Engine{MinRAM: 64}
	for _, tc := range []struct {
		name                 string
		persistent, tmp, ram int
		gzip                 bool
		want                 StorageStrategy
	}{
		{"raw", 32, 200, 512, true, PersistentRaw},
		{"compressed", 9, 200, 512, true, PersistentGzip},
		{"tmp", 1, 200, 512, true, TmpPilot},
		{"no gzip", 9, 200, 512, false, TmpPilot},
		{"low ram", 32, 200, 32, true, ""},
		{"low space", 1, 3, 512, true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &probe.DevicePassport{PersistentFreeMB: tc.persistent, TmpFreeMB: tc.tmp, TotalRAMMB: tc.ram, HasGzip: tc.gzip}
			got, err := e.Place(p, raw)
			if got.Strategy != tc.want || (err != nil) != (tc.want == "") {
				t.Fatalf("strategy %q, err=%v", got.Strategy, err)
			}
			if got.Strategy == PersistentGzip {
				r, err := gzip.NewReader(bytes.NewReader(got.Data))
				if err != nil {
					t.Fatal(err)
				}
				defer r.Close()
				unpacked, err := io.ReadAll(r)
				if err != nil || !bytes.Equal(unpacked, raw) {
					t.Fatal("compressed binary changed")
				}
			}
		})
	}
}
