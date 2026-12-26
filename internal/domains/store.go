package domains

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/disfelz/unblock/manifests"
)

const (
	MaxDomains     = 8192
	maxImportBytes = 1024 * 1024
)

var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

type UpdateResult struct {
	Domains    []string `json:"domains"`
	Added      int      `json:"added"`
	Duplicates int      `json:"duplicates"`
	Invalid    []string `json:"invalid,omitempty"`
	Total      int      `json:"total"`
	Cancelled  bool     `json:"cancelled,omitempty"`
}

// DefaultList returns the embedded pre-installed domain list (list-general.txt).
func DefaultList() []string {
	valid, _ := ParseText(manifests.DefaultDomains)
	return valid
}

// Normalize cleans a single domain entry (supports bare domains, *.domain, .domain, or full URLs).
func Normalize(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.Hostname() == "" {
			return "", false
		}
		s = u.Host
	} else if idx := strings.IndexAny(s, "/?#"); idx >= 0 {
		s = s[:idx]
	}
	if host, port, err := net.SplitHostPort(s); err == nil && host != "" {
		if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
			return "", false
		}
		s = host
	}
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "*.")
	s = strings.Trim(s, ".")
	if !ValidDomain(s) {
		return "", false
	}
	return s, true
}

// ValidDomain reports whether s is a normalized DNS domain name (at least one dot, not an IP).
func ValidDomain(s string) bool {
	if s == "" || len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	if _, err := netip.ParseAddr(s); err == nil || strings.Trim(s, "0123456789.") == "" {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if !hostLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// NormalizeSuffixes validates routing suffixes and preserves their first-seen order.
func NormalizeSuffixes(values []string) ([]string, error) {
	seen := make(map[string]struct{}, min(len(values), MaxDomains))
	suffixes := make([]string, 0, min(len(values), MaxDomains))
	for _, value := range values {
		domain := strings.ToLower(strings.Trim(strings.TrimPrefix(strings.TrimSpace(value), "*."), "."))
		if !ValidDomain(domain) {
			return nil, fmt.Errorf("список содержит недопустимый домен")
		}
		if _, ok := seen[domain]; !ok {
			seen[domain] = struct{}{}
			suffixes = append(suffixes, domain)
			if len(suffixes) > MaxDomains {
				break
			}
		}
	}
	if len(suffixes) == 0 || len(suffixes) > MaxDomains {
		return nil, fmt.Errorf("задайте от 1 до %d уникальных доменных суффиксов", MaxDomains)
	}
	return suffixes, nil
}

// ParseText extracts unique normalized domains from newline/comma/space-separated text.
// Lines starting with '#' and inline '#...' comments are ignored.
func ParseText(raw string) (valid []string, invalid []string) {
	raw = strings.TrimPrefix(raw, "\xef\xbb\xbf")
	seen := make(map[string]struct{})
	seenInvalid := make(map[string]struct{})

	for _, line := range strings.Split(raw, "\n") {
		line, _, _ = strings.Cut(line, "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		tokens := strings.FieldsFunc(line, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\r'
		})
		for _, tok := range tokens {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			d, ok := Normalize(tok)
			if !ok {
				if _, dup := seenInvalid[tok]; !dup && len(invalid) < 16 {
					seenInvalid[tok] = struct{}{}
					invalid = append(invalid, tok)
				}
				continue
			}
			if _, dup := seen[d]; dup {
				continue
			}
			seen[d] = struct{}{}
			valid = append(valid, d)
		}
	}
	return valid, invalid
}

type Store struct {
	path string
}

func DefaultStore() (*Store, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return nil, err
	}
	return NewStore(filepath.Join(dir, "UNBLOCK", "domains.txt")), nil
}

func NewStore(path string) *Store {
	return &Store{path: path}
}

func (s *Store) Path() string { return s.path }

// Load returns the saved domain list, initializing it from the embedded list-general.txt on first run.
func (s *Store) Load() ([]string, error) {
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	return s.load()
}
func (s *Store) load() ([]string, error) {
	data, err := readBounded(s.path, MaxDomains*255)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			def := DefaultList()
			return def, s.write(def)
		}
		return nil, err
	}
	valid, bad := ParseText(string(data))
	if len(bad) > 0 || len(valid) > MaxDomains || len(valid) == 0 {
		return nil, errors.New("повреждён domains.txt. Сохраните копию и исправьте список перед продолжением")
	}
	if valid == nil {
		valid = []string{}
	}
	return valid, nil
}

// Save normalizes, deduplicates, and writes the domain list atomically.
func (s *Store) Save(list []string) ([]string, error) {
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	valid, bad := ParseText(strings.Join(list, "\n"))
	if len(bad) > 0 || len(valid) == 0 {
		return nil, errors.New("нужен непустой список без ошибок")
	}
	if len(valid) > MaxDomains {
		return nil, fmt.Errorf("список доменов превышает лимит (%d)", MaxDomains)
	}
	if err := s.write(valid); err != nil {
		return nil, err
	}
	if valid == nil {
		valid = []string{}
	}
	return valid, nil
}

// Add parses raw text and appends unique valid domains to the saved list.
func (s *Store) Add(raw string) (UpdateResult, error) {
	if len(raw) > maxImportBytes {
		return UpdateResult{}, errors.New("список превышает 1 МиБ")
	}
	unlock, err := s.lock()
	if err != nil {
		return UpdateResult{}, err
	}
	defer unlock()
	current, err := s.load()
	if err != nil {
		return UpdateResult{}, err
	}
	incoming, invalid := ParseText(raw)
	seen := make(map[string]struct{}, len(current)+len(incoming))
	merged := make([]string, 0, len(current)+len(incoming))
	for _, d := range current {
		if _, ok := seen[d]; !ok {
			seen[d] = struct{}{}
			merged = append(merged, d)
		}
	}
	added := 0
	dups := 0
	for _, d := range incoming {
		if _, ok := seen[d]; ok {
			dups++
			continue
		}
		if len(merged) >= MaxDomains {
			return UpdateResult{}, fmt.Errorf("список доменов превышает лимит (%d)", MaxDomains)
		}
		seen[d] = struct{}{}
		merged = append(merged, d)
		added++
	}
	if added > 0 {
		if err := s.write(merged); err != nil {
			return UpdateResult{}, err
		}
	}
	return UpdateResult{
		Domains:    merged,
		Added:      added,
		Duplicates: dups,
		Invalid:    invalid,
		Total:      len(merged),
	}, nil
}

// Replace overwrites the saved list with parsed domains from raw text.
func (s *Store) Replace(raw string) (UpdateResult, error) {
	incoming, invalid := ParseText(raw)
	if len(raw) > MaxDomains*255 || len(invalid) > 0 {
		return UpdateResult{}, errors.New("замена отменена. Исправьте ошибки в списке")
	}
	unlock, err := s.lock()
	if err != nil {
		return UpdateResult{}, err
	}
	defer unlock()
	if len(incoming) == 0 {
		return UpdateResult{}, errors.New("не найдено ни одного корректного домена")
	}
	if len(incoming) > MaxDomains {
		return UpdateResult{}, fmt.Errorf("список доменов превышает лимит (%d)", MaxDomains)
	}
	if err := s.write(incoming); err != nil {
		return UpdateResult{}, err
	}
	return UpdateResult{
		Domains: incoming,
		Added:   len(incoming),
		Invalid: invalid,
		Total:   len(incoming),
	}, nil
}

// Remove deletes a single domain from the saved list.
func (s *Store) Remove(domain string) ([]string, error) {
	target, ok := Normalize(domain)
	if !ok {
		target = strings.ToLower(strings.TrimSpace(domain))
	}
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	current, err := s.load()
	if err != nil {
		return nil, err
	}
	next := make([]string, 0, len(current))
	for _, d := range current {
		if d != target {
			next = append(next, d)
		}
	}
	if len(next) == 0 {
		return nil, errors.New("нельзя удалить последний домен")
	}
	if err := s.write(next); err != nil {
		return nil, err
	}
	return next, nil
}

// ResetDefault restores the pre-installed list-general.txt and persists it.
func (s *Store) ResetDefault() ([]string, error) {
	unlock, err := s.lock()
	if err != nil {
		return nil, err
	}
	defer unlock()
	def := DefaultList()
	if err := s.write(def); err != nil {
		return nil, err
	}
	return def, nil
}

// ImportFile reads a .txt domain list from disk and either merges or replaces the active list.
func (s *Store) ImportFile(filePath string, replace bool) (UpdateResult, error) {
	data, err := ReadImport(filePath)
	if err != nil {
		return UpdateResult{}, err
	}
	if replace {
		return s.Replace(string(data))
	}
	return s.Add(string(data))
}

func (s *Store) write(list []string) error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return err
	}
	var body string
	if len(list) > 0 {
		body = strings.Join(list, "\n") + "\n"
	}
	return AtomicWrite(s.path, []byte(body))
}

func ReadImport(path string) ([]byte, error) { return readBounded(path, maxImportBytes) }
func readBounded(path string, max int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > max {
		return nil, errors.New("нужен обычный TXT-файл в пределах лимита")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if int64(len(data)) > max {
		return nil, errors.New("слишком большой список доменов")
	}
	return data, err
}

func AtomicWrite(name string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(name), ".unblock-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), name)
}

func (s *Store) lock() (func(), error) {
	if err := os.MkdirAll(filepath.Dir(s.path), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(s.path+".lock", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err = lockFile(f); err != nil {
		f.Close()
		return nil, errors.New("список доменов занят. Повторите операцию")
	}
	return func() { f.Close() }, nil
}
