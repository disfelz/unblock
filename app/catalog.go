package app

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/disfelz/unblock/internal/transport"
)

var (
	errLocked    = errors.New("защищённое хранилище недоступно для этого пользователя. Проверьте учётную запись Windows")
	errCatalog   = errors.New("не удалось открыть или сохранить библиотеку. Проверьте права, свободное место и резервную копию catalog.json.bak")
	errVersion   = errors.New("для этой библиотеки нужна более новая версия UNBLOCK. Файлы оставлены без изменений")
	errChanged   = errors.New("библиотека изменилась в другом окне. Обновите список перед продолжением")
	idPattern    = regexp.MustCompile("^[0-9a-f]{32}$")
	loginPattern = regexp.MustCompile("^[a-zA-Z_][a-zA-Z0-9_.-]{0,63}$")
)

type Server struct {
	ID          string `json:"ID"`
	Name        string `json:"Name"`
	Protocol    string `json:"Protocol"`
	Host        string `json:"Host"`
	Port        int    `json:"Port"`
	Unavailable bool   `json:"Unavailable"`
	Session     bool   `json:"Session"`
}
type Router struct {
	ID          string `json:"ID"`
	Name        string `json:"Name"`
	Host        string `json:"Host"`
	Port        int    `json:"Port"`
	Username    string `json:"Username"`
	Fingerprint string `json:"Fingerprint"`
	LegacyRSA   bool   `json:"LegacyRSA"`
	Model       string `json:"Model"`
	Firmware    string `json:"Firmware"`
	Checked     string `json:"Checked"`
	LastStatus  string `json:"LastStatus"`
	Profile     string `json:"Profile"`
	Preset      string `json:"Preset"`
	Pilot       string `json:"Pilot"`
	Upstream    string `json:"Upstream"`
	Remembered  bool   `json:"Remembered"`
	Session     bool   `json:"Session"`
}
type Library struct {
	Servers  []Server `json:"Servers"`
	Routers  []Router `json:"Routers"`
	Active   string   `json:"Active"`
	Selected string   `json:"Selected"`
	Warning  string   `json:"Warning"`
}
type catalog struct {
	Version   int
	Revision  string
	Active    string
	Selected  string
	Routers   []Router
	Profiles  map[string][]byte
	Passwords map[string][]byte
}
type repository struct {
	root     string
	revision string
	session  map[string]string
	crypt    func([]byte, string, bool) ([]byte, error)
}

func randomID() string { var b [16]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }
func newRepo(root string) *repository {
	return &repository{root: root, session: map[string]string{}, crypt: dpapi}
}
func (a *App) repo() *repository {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.library == nil {
		base, err := os.UserCacheDir()
		if err != nil {
			base = ""
		} else {
			base = filepath.Join(base, "UNBLOCK")
		}
		a.library = newRepo(base)
	}
	return a.library
}
func validName(s string) bool {
	if strings.TrimSpace(s) == "" || utf8.RuneCountInString(s) > 100 || !utf8.ValidString(s) || strings.Contains(s, "://") {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
			return false
		}
	}
	return true
}
func validIP(s string) bool { ip, err := netip.ParseAddr(s); return s == "" || err == nil && ip.Is4() }
func (r Router) config() transport.Config {
	return transport.Config{RouterID: r.ID, Host: r.Host, Port: r.Port, Username: r.Username, Fingerprint: r.Fingerprint, LegacyRSA: r.LegacyRSA}
}
func (r Router) label() string {
	return fmt.Sprintf("%s:%d|%s|%s", r.Host, r.Port, r.Username, r.Fingerprint)
}
func (c *catalog) router(id string) *Router {
	for i := range c.Routers {
		if c.Routers[i].ID == id {
			return &c.Routers[i]
		}
	}
	return nil
}
func (c *catalog) valid() bool {
	if c.Version != 1 || !idPattern.MatchString(c.Revision) || len(c.Profiles) > 256 || len(c.Routers) > 64 || c.Profiles == nil || c.Passwords == nil {
		return false
	}
	seen := map[string]bool{}
	for _, r := range c.Routers {
		if !idPattern.MatchString(r.ID) || seen[r.ID] || !validName(r.Name) || !loginPattern.MatchString(r.Username) || !transport.ValidIdentity(r.config()) || !validIP(r.Upstream) || !validIP(r.Pilot) || r.Profile != "" && c.Profiles[r.Profile] == nil {
			return false
		}
		switch r.Preset {
		case "global", "blocked-only", "ru-direct":
		default:
			return false
		}
		seen[r.ID] = true
	}
	for id := range c.Profiles {
		if !idPattern.MatchString(id) || seen[id] {
			return false
		}
	}
	for id := range c.Passwords {
		if !seen[id] {
			return false
		}
	}
	return (c.Active == "" || seen[c.Active]) && (c.Selected == "" || c.Profiles[c.Selected] != nil)
}

// The two snapshots contain identical ciphertext after each successful commit,
// including forget/delete. Never roll back an intentional deletion on normal restart.
type snapshot struct {
	Data     json.RawMessage
	Checksum string
}

func readCatalog(path string) (*catalog, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 32<<20 {
		return nil, errCatalog
	}
	data, err := os.ReadFile(path)
	var envelope snapshot
	var c catalog
	if err != nil || json.Unmarshal(data, &envelope) != nil || fmt.Sprintf("%x", sha256.Sum256(envelope.Data)) != envelope.Checksum || json.Unmarshal(envelope.Data, &c) != nil {
		return nil, errCatalog
	}
	if c.Version > 1 {
		return nil, errVersion
	}
	if !c.valid() {
		return nil, errCatalog
	}
	return &c, nil
}
func atomicSave(path string, b []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".catalog-*")
	if err != nil {
		return errCatalog
	}
	defer os.Remove(f.Name())
	if transport.ProtectCatalog(f.Name()) != nil {
		f.Close()
		return errCatalog
	}
	_, err = f.Write(b)
	if errors.Join(err, f.Sync(), f.Close()) != nil || os.Rename(f.Name(), path) != nil {
		return errCatalog
	}
	return nil
}
func (repo *repository) access(refresh, write bool, fn func(*catalog) error) (string, error) {
	if repo.root == "" || os.MkdirAll(repo.root, 0700) != nil {
		return "", errCatalog
	}
	path := filepath.Join(repo.root, "catalog.json")
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return "", errCatalog
	}
	defer lock.Close()
	if ok, err := transport.LockCatalog(lock); err != nil || !ok {
		return "", errors.New("библиотека занята. Повторите действие")
	}
	c, err := readCatalog(path)
	warning := ""
	if errors.Is(err, errVersion) {
		return "", errVersion
	}
	if err != nil {
		backup, e := readCatalog(path + ".bak")
		if e == nil {
			c = backup
			warning = "Основной файл повреждён. Загружена резервная копия."
		} else if errors.Is(err, os.ErrNotExist) && errors.Is(e, os.ErrNotExist) {
			c = &catalog{Version: 1, Profiles: map[string][]byte{}, Passwords: map[string][]byte{}}
		} else {
			return "", errCatalog
		}
	}
	if !refresh && repo.revision != c.Revision {
		return "", errChanged
	}
	if refresh {
		repo.revision = c.Revision
	}
	// Failed vault writes leave no recoverable secret. Hide expired session
	// placeholders on restart, without removing unreadable encrypted records.
	for id, blob := range c.Profiles {
		if len(blob) == 0 && repo.session[id+"|server"] == "" {
			c.unlink(id)
		}
	}
	for id, blob := range c.Passwords {
		if len(blob) == 0 && repo.session[id+"|"+c.router(id).label()] == "" {
			delete(c.Passwords, id)
		}
	}
	before := maps.Clone(repo.session)
	committed := false
	defer func() {
		if !committed {
			repo.session = before
		}
	}()
	if err = fn(c); err != nil {
		return "", err
	}
	if !write {
		return warning, nil
	}
	c.Revision = randomID()
	if !c.valid() {
		return "", errors.New("проверьте параметры роутера, профиль и лимиты библиотеки")
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return "", errCatalog
	}
	encoded, err := json.Marshal(snapshot{raw, fmt.Sprintf("%x", sha256.Sum256(raw))})
	if err != nil || len(encoded) > 32<<20 || atomicSave(path, encoded) != nil {
		return "", errCatalog
	}
	committed = true
	repo.revision = c.Revision
	if atomicSave(path+".bak", encoded) != nil {
		return "", errors.New("основной файл сохранён, но обновить резервную копию не удалось. Повторите сохранение")
	}
	return warning, nil
}
func (repo *repository) protect(id, label, value string) []byte {
	data := []byte(value)
	defer clear(data)
	b, err := repo.crypt(data, "UNBLOCK.v1."+id+"."+label, true)
	if err != nil {
		repo.session[id+"|"+label] = value
		return []byte{}
	}
	delete(repo.session, id+"|"+label)
	return b
}
func (repo *repository) reveal(id, label string, b []byte) (string, error) {
	if len(b) == 0 {
		if v, ok := repo.session[id+"|"+label]; ok {
			return v, nil
		}
		return "", errLocked
	}
	data, err := repo.crypt(b, "UNBLOCK.v1."+id+"."+label, false)
	defer clear(data)
	if err != nil {
		return "", errLocked
	}
	return string(data), nil
}

func (c *catalog) unlink(id string) {
	delete(c.Profiles, id)
	if c.Selected == id {
		c.Selected = ""
	}
	for i, r := range c.Routers {
		if r.Profile == id {
			c.Routers[i].Profile = ""
			c.Routers[i].Upstream = ""
		}
	}
}
