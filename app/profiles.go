package app

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/disfelz/unblock/internal/engines/singbox"
)

type savedProfile struct {
	Name string
	Link string
}
type ImportReport struct {
	Added      int      `json:"Added"`
	Duplicates int      `json:"Duplicates"`
	Rejected   []string `json:"Rejected"`
}

func metadata(id string, p savedProfile) (Server, [32]byte, error) {
	var empty [32]byte
	if p.Link == "" || len(p.Link) > 16384 || !utf8.ValidString(p.Link) {
		return Server{}, empty, errors.New("нужен профиль UTF-8 до 16 КБ")
	}
	config, err := singbox.NormalizeProfile(p.Link)
	if err != nil {
		return Server{}, empty, err
	}
	host, _ := config["server"].(string)
	port, _ := config["server_port"].(int)
	protocol, _ := config["type"].(string)
	if host == "" || port < 1 || port > 65535 || protocol == "" {
		return Server{}, empty, errors.New("не удалось определить адрес или порт сервера")
	}
	name := strings.TrimSpace(p.Name)
	if name == "" && protocol != "wireguard" {
		if _, fragment, ok := strings.Cut(p.Link, "#"); ok {
			name, err = url.PathUnescape(fragment)
			if err != nil {
				return Server{}, empty, errors.New("некорректное кодирование имени")
			}
			name = strings.TrimSpace(name)
		}
	}
	if name == "" {
		name = host
	}
	if !validName(name) {
		return Server{}, empty, errors.New("проверьте название, не более 100 символов")
	}
	raw, err := json.Marshal(config)
	if err != nil {
		return Server{}, empty, errors.New("ошибка нормализации")
	}
	return Server{ID: id, Name: name, Host: host, Port: port, Protocol: protocol}, sha256.Sum256(raw), nil
}
func (repo *repository) profile(c *catalog, id string) (savedProfile, error) {
	var p savedProfile
	val, err := repo.reveal(id, "server", c.Profiles[id])
	if err != nil || json.Unmarshal([]byte(val), &p) != nil {
		return p, errLocked
	}
	return p, nil
}
func (repo *repository) list() (Library, error) {
	view := Library{Servers: []Server{}, Routers: []Router{}}
	warning, err := repo.access(true, false, func(c *catalog) error {
		view.Active = c.Active
		view.Selected = c.Selected
		for _, r := range c.Routers {
			if _, ok := repo.session["legacy:"+r.label()]; ok {
				r.Remembered = true
				r.Session = true
			} else if blob, ok := c.Passwords[r.ID]; ok {
				_, e := repo.reveal(r.ID, r.label(), blob)
				r.Remembered = e == nil
				r.Session = len(blob) == 0
				if e != nil && len(blob) > 0 {
					view.Warning = "Один из паролей недоступен. Проверьте пользователя Windows. "
				}
			}
			view.Routers = append(view.Routers, r)
		}
		for id, blob := range c.Profiles {
			p, e := repo.profile(c, id)
			m, _, me := metadata(id, p)
			if e != nil || me != nil {
				m = Server{ID: id, Name: "Профиль недоступен", Unavailable: true}
			}
			m.Session = len(blob) == 0
			view.Servers = append(view.Servers, m)
		}
		return nil
	})
	view.Warning += warning
	return view, err
}
func (a *App) Library() (Library, error) {
	if !a.reserveUpdate() {
		return Library{}, errBusy
	}
	defer a.releaseUpdate()
	return a.repo().list()
}
func (repo *repository) importBatch(items []savedProfile, edit string) (ImportReport, error) {
	report := ImportReport{Rejected: []string{}}
	if len(items) > 256 {
		return report, errors.New("максимум 256 записей за один раз")
	}
	_, err := repo.access(false, true, func(c *catalog) error {
		if edit != "" && (len(items) != 1 || c.Profiles[edit] == nil) {
			return errors.New("выберите один существующий профиль")
		}
		seen := map[[32]byte]bool{}
		for id := range c.Profiles {
			if id == edit {
				continue
			}
			if p, e := repo.profile(c, id); e == nil {
				if _, digest, e := metadata(id, p); e == nil {
					seen[digest] = true
				}
			}
		}
		for i, p := range items {
			if edit != "" && p.Link == "" {
				old, e := repo.profile(c, edit)
				if e != nil {
					return e
				}
				p.Link = old.Link
			}
			if p.Link == "" && edit == "" {
				continue
			}
			_, digest, e := metadata(edit, p)
			if e != nil {
				report.Rejected = append(report.Rejected, fmt.Sprintf("Строка %d · %s", i+1, e))
				continue
			}
			if seen[digest] {
				report.Duplicates++
				continue
			}
			id := edit
			if id == "" {
				if len(c.Profiles) >= 256 {
					return errors.New("лимит библиотеки 256 серверов. Освободите место и повторите импорт")
				}
				id = randomID()
			}
			data, _ := json.Marshal(p)
			blob := repo.protect(id, "server", string(data))
			if len(blob) == 0 && len(c.Profiles[id]) > 0 {
				return errLocked
			}
			c.Profiles[id] = blob
			seen[digest] = true
			report.Added++
		}
		return nil
	})
	return report, err
}
func (a *App) ImportProfiles(raw, name, edit string) (ImportReport, error) {
	if !a.reserveUpdate() {
		return ImportReport{}, errBusy
	}
	defer a.releaseUpdate()
	if len(raw) > 1<<20 || !utf8.ValidString(raw) {
		return ImportReport{}, errors.New("нужен текст UTF-8 до 1 МБ")
	}
	raw = strings.TrimSpace(strings.TrimPrefix(raw, "\ufeff"))
	lines := []string{raw}
	if !(strings.HasPrefix(raw, "[Interface]") || strings.HasPrefix(raw, "[Peer]") || strings.HasPrefix(raw, "#") && strings.Contains(raw, "[Interface]")) {
		if strings.Count(raw, "\n") >= 256 {
			return ImportReport{}, errors.New("максимум 256 строк")
		}
		lines = strings.Split(raw, "\n")
	}
	items := make([]savedProfile, len(lines))
	for i, line := range lines {
		items[i] = savedProfile{name, strings.TrimSpace(line)}
	}
	return a.repo().importBatch(items, edit)
}

func (repo *repository) legacy(dir, file, label string) (string, error) {
	path := filepath.Join(repo.root, dir, file+".dpapi")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > 32768 {
		return "", errLocked
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", errLocked
	}
	data, err := repo.crypt(raw, label, false)
	defer clear(data)
	if err != nil || !utf8.Valid(data) {
		return "", errLocked
	}
	return string(data), nil
}
func (a *App) ImportLegacyProfiles() (ImportReport, error) {
	if !a.reserveUpdate() {
		return ImportReport{}, errBusy
	}
	defer a.releaseUpdate()
	repo := a.repo()
	entries, err := os.ReadDir(filepath.Join(repo.root, "VlessProfiles-v1"))
	if err != nil {
		return ImportReport{}, errors.New("каталог VlessProfiles-v1 недоступен")
	}
	var items []savedProfile
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".dpapi")
		if !ok || !idPattern.MatchString(id) {
			continue
		}
		raw, e := repo.legacy("VlessProfiles-v1", id, "UNBLOCK.VLESS.DPAPI.v1")
		var p savedProfile
		if e != nil || json.Unmarshal([]byte(raw), &p) != nil || p.Link == "" {
			p = savedProfile{Link: "invalid"}
		}
		items = append(items, p)
		if len(items) > 256 {
			return ImportReport{}, errCatalog
		}
	}
	return repo.importBatch(items, "")
}
func (a *App) DeleteProfile(id string) error {
	if !a.reserveUpdate() {
		return errBusy
	}
	defer a.releaseUpdate()
	repo := a.repo()
	_, err := repo.access(false, true, func(c *catalog) error {
		if c.Profiles[id] == nil {
			return errChanged
		}
		c.unlink(id)
		delete(repo.session, id+"|server")
		return nil
	})
	return err
}
