package artifacts

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/disfelz/unblock/manifests"
)

const limit = 64 << 20

type Asset struct {
	URL    string `json:"url"`
	Member string `json:"binary_in_archive"`
	SHA256 string `json:"sha256"`
}

type Engine struct {
	Version   string           `json:"version"`
	MinFlash  int              `json:"min_flash_mb"`
	MinRAM    int              `json:"min_ram_mb"`
	Artifacts map[string]Asset `json:"artifacts"`
}

func Load() (Engine, error) {
	var manifest struct {
		Schema  int               `json:"schema_version"`
		Engines map[string]Engine `json:"engines"`
	}
	err := json.Unmarshal(manifests.Engines, &manifest)
	e := manifest.Engines["sing-box"]
	if err != nil || manifest.Schema != 1 || e.Version == "" || e.MinRAM <= 0 || e.MinFlash <= 0 || len(e.Artifacts) == 0 {
		return Engine{}, errors.New("invalid embedded engine manifest")
	}
	for _, a := range e.Artifacts {
		digest, err := hex.DecodeString(a.SHA256)
		u, urlErr := url.Parse(a.URL)
		if err != nil || len(digest) != sha256.Size || urlErr != nil || u.Scheme != "https" || u.Host != "github.com" ||
			!strings.HasPrefix(u.Path, "/SagerNet/sing-box/releases/download/v"+e.Version+"/") || a.Member == "" {
			return Engine{}, errors.New("invalid sing-box release entry")
		}
	}
	return e, nil
}

// Fetch validates the cached archive on every use. The executable is extracted
// from that verified copy, so there is no independently trusted binary cache.
func Fetch(ctx context.Context, cache, arch string, skip bool) ([]byte, error) {
	if skip && !allowSkip {
		return nil, errors.New("--skip-checksum requires a build with -tags unblockdev")
	}
	e, err := Load()
	if err != nil {
		return nil, err
	}
	a, ok := e.Artifacts[arch]
	if !ok {
		return nil, errors.New("no pinned binary for this userspace architecture")
	}
	httpClient := &http.Client{Timeout: 90 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		h := req.URL.Host
		if len(via) >= 5 || req.URL.Scheme != "https" || (h != "github.com" && h != "release-assets.githubusercontent.com" && h != "objects.githubusercontent.com") {
			return errors.New("untrusted release redirect")
		}
		return nil
	}}
	return fetch(ctx, httpClient, cache, a, skip)
}

func fetch(ctx context.Context, client *http.Client, cache string, a Asset, skip bool) ([]byte, error) {
	valid := func(data []byte) bool {
		return skip || fmt.Sprintf("%x", sha256.Sum256(data)) == a.SHA256
	}
	path := filepath.Join(cache, a.SHA256+".tar.gz")
	f, err := os.Open(path)
	if err == nil {
		raw, readErr := readBounded(f)
		f.Close()
		if readErr == nil && valid(raw) {
			return extract(raw, a.Member)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.URL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("release download returned HTTP %d", resp.StatusCode)
	}
	raw, err := readBounded(resp.Body)
	if err != nil {
		return nil, err
	}
	if !valid(raw) {
		return nil, errors.New("release checksum mismatch")
	}
	bin, err := extract(raw, a.Member)
	if err != nil {
		return nil, err
	}
	if skip {
		return bin, nil
	}
	if err := os.MkdirAll(cache, 0700); err != nil {
		return nil, err
	}
	tmp, err := os.CreateTemp(cache, ".download-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(raw)
	closeErr := tmp.Close()
	if err := errors.Join(err, closeErr); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return nil, err
	}
	return bin, nil
}

func readBounded(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if len(b) > limit {
		return nil, errors.New("artifact exceeds size limit")
	}
	return b, err
}

func extract(raw []byte, member string) ([]byte, error) {
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, errors.New("invalid gzip archive")
	}
	defer gz.Close()
	tarReader := tar.NewReader(io.LimitReader(gz, limit+1))
	for {
		header, err := tarReader.Next()
		if err != nil {
			return nil, errors.New("binary missing from release archive")
		}
		if header.Name != member {
			continue
		}
		if header.Typeflag != tar.TypeReg || header.Size <= 0 || header.Size > limit {
			return nil, errors.New("invalid binary archive entry")
		}
		data, err := readBounded(tarReader)
		if err != nil || int64(len(data)) != header.Size || !bytes.HasPrefix(data, []byte("\x7fELF")) {
			return nil, errors.New("invalid ELF payload")
		}
		return data, nil
	}
}
