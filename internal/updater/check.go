package updater

import (
	"context"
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
)

const releases = "https://api.github.com/repos/disfelz/unblock/releases"
const download = "https://github.com/disfelz/unblock/releases/download/v"

type Release struct {
	Tag     string `json:"tag_name"`
	Notes   string `json:"body"`
	Draft   bool   `json:"draft"`
	Preview bool   `json:"prerelease"`
}
type Cache struct {
	Preview bool
	ETag    string
	Release Release
}
type Candidate struct {
	Version, Notes string
	signed         []byte
	manifest       Manifest
}

func allowed(u *url.URL) bool {
	if u.Scheme != "https" || u.User != nil {
		return false
	}
	switch u.Host {
	case "api.github.com":
		return u.Path == "/repos/disfelz/unblock/releases" || u.Path == "/repos/disfelz/unblock/releases/latest"
	case "github.com":
		return strings.HasPrefix(u.Path, "/disfelz/unblock/releases/download/v")
	case "release-assets.githubusercontent.com", "objects.githubusercontent.com":
		return true
	}
	return false
}

var client = &http.Client{Timeout: 90 * time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
	if !allowed(req.URL) || len(via) > 4 {
		return invalid
	}
	req.Header.Del("Referer")
	return nil
}}
var offline = errors.New("Не удалось получить обновление. Проверьте подключение и повторите позже.")
var limit = errors.New("GitHub ограничил запросы. Повторите проверку позже.")
var missing = errors.New("Релиз или пакет ещё не опубликован.")

func get(ctx context.Context, address string, max int64, etag string, progress func(int)) ([]byte, string, error) {
	req, e := http.NewRequestWithContext(ctx, "GET", address, nil)
	if e != nil || !allowed(req.URL) {
		return nil, "", invalid
	}
	req.Header.Set("User-Agent", "UNBLOCK")
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	res, e := client.Do(req)
	if e != nil {
		return nil, "", offline
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 200:
	case 304:
		if etag != "" {
			return nil, etag, nil
		}
		return nil, "", invalid
	case 403, 429:
		return nil, "", limit
	case 404:
		return nil, "", missing
	default:
		return nil, "", offline
	}
	if res.ContentLength > max {
		return nil, "", invalid
	}
	var body []byte
	buf := make([]byte, 64<<10)
	for {
		n, err := res.Body.Read(buf)
		if int64(len(body)+n) > max {
			return nil, "", invalid
		}
		body = append(body, buf[:n]...)
		if progress != nil {
			progress(int(int64(len(body)) * 100 / max))
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, "", offline
		}
	}
	if len(body) == 0 {
		return nil, "", invalid
	}
	return body, res.Header.Get("ETag"), nil
}
func Check(ctx context.Context, current string, preview bool, cache *Cache) (*Candidate, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	endpoint := releases + "/latest"
	if preview {
		endpoint = releases + "?per_page=30"
	}
	if preview != cache.Preview {
		*cache = Cache{Preview: preview}
	}
	raw, tag, e := get(ctx, endpoint, 2<<20, cache.ETag, nil)
	if errors.Is(e, missing) && !preview {
		return nil, fmt.Errorf("%w Стабильных выпусков пока нет. Для проверки RC включите экспериментальный канал.", missing)
	}
	if e != nil {
		return nil, e
	}
	if raw != nil {
		var entries []Release
		if preview {
			if json.Unmarshal(raw, &entries) != nil {
				return nil, invalid
			}
		} else {
			var one Release
			if json.Unmarshal(raw, &one) != nil {
				return nil, invalid
			}
			entries = []Release{one}
		}
		var best Release
		for _, item := range entries {
			if item.Draft || item.Preview && !preview || !strings.HasPrefix(item.Tag, "v") {
				continue
			}
			v := item.Tag[1:]
			if _, ok := parse(v); !ok || (!preview && strings.Contains(v, "-")) {
				continue
			}
			if best.Tag == "" || newer(v, best.Tag[1:], preview) {
				best = item
			}
		}
		if best.Tag == "" {
			return nil, missing
		}
		if len(best.Notes) > 4000 {
			best.Notes = strings.ToValidUTF8(best.Notes[:4000], "") + "…"
		}
		*cache = Cache{preview, tag, best}
	}
	r := cache.Release
	if r.Draft || r.Preview && !preview || !strings.HasPrefix(r.Tag, "v") {
		return nil, invalid
	}
	v := r.Tag[1:]
	if !newer(v, current, preview) {
		return nil, nil
	}
	candidate := &Candidate{Version: v, Notes: r.Notes}
	if !Trusted() {
		return candidate, errors.New("Автоустановка недоступна. В этой сборке нет ключа подписи релизов.")
	}
	candidate.signed, _, e = get(ctx, download+v+"/"+Metadata, 4096, "", nil)
	if e != nil {
		return candidate, e
	}
	candidate.manifest, e = verify(candidate.signed, current, v, preview)
	return candidate, e
}

var diskError = errors.New("Не удалось подготовить обновление. Проверьте место и доступ к папке программы или обновите вручную.")

type Stage struct {
	dir      string
	version  string
	nextHash string
}

func (s *Stage) Discard() {
	for _, f := range []string{Asset, Metadata, "helper.exe", "next.exe"} {
		os.Remove(filepath.Join(s.dir, f))
	}
	os.Remove(s.dir)
}
func (c *Candidate) Download(ctx context.Context, progress func(int)) (*Stage, error) {
	if !supported() || c.manifest.Version == "" || c.manifest.Version != c.Version {
		return nil, invalid
	}
	exe, e := os.Executable()
	if e != nil || !strings.EqualFold(filepath.Base(exe), binaryName) {
		return nil, diskError
	}
	if !authentic(exe) {
		return nil, errors.New("Подпись Authenticode текущей программы не прошла проверку. Скачайте проверенный выпуск вручную.")
	}
	raw, _, e := get(ctx, download+c.Version+"/"+Asset, c.manifest.Size, "", progress)
	if e != nil {
		return nil, e
	}
	if int64(len(raw)) != c.manifest.Size || digest(raw) != c.manifest.SHA256 {
		return nil, invalid
	}
	d, e := os.MkdirTemp(filepath.Dir(exe), ".unblock-ota-")
	if e != nil {
		return nil, diskError
	}
	stage := &Stage{dir: d, version: c.Version}
	for name, data := range map[string][]byte{Asset: raw, Metadata: c.signed} {
		if e = create(filepath.Join(d, name), func(w io.Writer) error { _, err := w.Write(data); return err }); e != nil {
			stage.Discard()
			return nil, diskError
		}
	}
	return stage, nil
}
