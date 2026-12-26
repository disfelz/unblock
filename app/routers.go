package app

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/disfelz/unblock/internal/orchestrator"
	"github.com/disfelz/unblock/internal/transport"
)

var errBusy = errors.New("уже выполняется другая операция. Дождитесь завершения")
var errIdentity = errors.New("сначала проверьте адрес и ключ роутера")

// The same gate serializes router operations, catalog changes and updater handoff.
func (a *App) reserveUpdate() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.occupied {
		return false
	}
	a.occupied = true
	return true
}
func (a *App) releaseUpdate() { a.mu.Lock(); a.occupied = false; a.cancel = nil; a.mu.Unlock() }
func (a *App) begin(timeout time.Duration) (context.Context, func(), error) {
	if !a.reserveUpdate() {
		return nil, nil, errBusy
	}
	ctx, cancel := context.WithTimeout(a.ctx, timeout)
	a.mu.Lock()
	a.cancel = cancel
	a.mu.Unlock()
	return ctx, func() { cancel(); a.releaseUpdate() }, nil
}
func (a *App) beginConnection(cfg transport.Config, timeout time.Duration) (context.Context, transport.Config, func(), error) {
	ctx, done, err := a.begin(timeout)
	if err != nil {
		return nil, transport.Config{}, nil, err
	}
	resolved, err := a.resolve(cfg)
	if err != nil {
		done()
		return nil, transport.Config{}, nil, err
	}
	return ctx, resolved, done, nil
}
func (a *App) resolve(cfg transport.Config) (transport.Config, error) {
	repo := a.repo()
	_, err := repo.access(false, false, func(c *catalog) error {
		r := c.router(cfg.RouterID)
		if r == nil || cfg.Host != r.Host || cfg.Port != r.Port || cfg.Username != r.Username || cfg.Fingerprint != r.Fingerprint || cfg.LegacyRSA != r.LegacyRSA {
			return errIdentity
		}
		if cfg.Password == "" {
			if legacy, ok := repo.session["legacy:"+r.label()]; ok {
				cfg.Password = legacy
				return nil
			}
			pw, e := repo.reveal(r.ID, r.label(), c.Passwords[r.ID])
			if e != nil {
				return e
			}
			cfg.Password = pw
		}
		return nil
	})
	return cfg, err
}
func (a *App) profileRaw(id string) (string, error) {
	var raw string
	repo := a.repo()
	_, err := repo.access(false, false, func(c *catalog) error {
		if c.Profiles[id] == nil {
			return errors.New("выберите профиль сервера")
		}
		p, e := repo.profile(c, id)
		if e != nil {
			return e
		}
		_, _, e = metadata(id, p)
		raw = p.Link
		return e
	})
	return raw, err
}

func (a *App) InspectRouter(cfg transport.Config, trust *transport.HostKeyChange) (*orchestrator.InspectionResult, error) {
	ctx, done, err := a.begin(35 * time.Second)
	if err != nil {
		return nil, err
	}
	defer done()
	if !loginPattern.MatchString(cfg.Username) || cfg.Name != "" && !validName(cfg.Name) {
		return nil, errors.New("проверьте имя и логин роутера")
	}
	repo := a.repo()
	var old string
	_, err = repo.access(false, false, func(c *catalog) error {
		if cfg.RouterID != "" {
			r := c.router(cfg.RouterID)
			if r == nil || cfg.Host != r.Host || cfg.Port != r.Port || cfg.Username != r.Username {
				return errIdentity
			}
			old = r.Fingerprint
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	observed, err := transport.ObserveKey(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if cfg.RouterID == "" && cfg.Port == 22 {
		if previous := transport.PreviousFingerprint(cfg.Host); previous != observed {
			old = previous
		}
	}
	change := transport.HostKeyChange{Host: cfg.Host, OldFingerprint: old, NewFingerprint: observed}
	if trust != nil && *trust != change {
		return nil, errors.New("ключ изменился во время подтверждения. Повторите проверку")
	}
	if observed != old {
		if trust == nil {
			return &orchestrator.InspectionResult{HostKeyChanged: &change}, nil
		}
		// Never reuse a previous identity's password when the host key changes.
		cfg.RouterID = ""
		if old != "" && cfg.Password == "" {
			return nil, errors.New("новый ключ требует ввода пароля заново")
		}
	}
	cfg.Fingerprint = observed
	r := Router{Host: cfg.Host, Port: cfg.Port, Username: cfg.Username, Fingerprint: observed, LegacyRSA: cfg.LegacyRSA}
	if cfg.UseLegacy && cfg.Password == "" {
		cfg.Password, err = repo.legacy("RouterSecrets-v1", fmt.Sprintf("%X", sha256.Sum256([]byte(r.label()))), "UNBLOCK.SSH.DPAPI.v1")
		if err != nil {
			return nil, errors.New("старый пароль для данного ключа не найден или недоступен")
		}
	} else if cfg.Password == "" && cfg.RouterID != "" {
		cfg, err = a.resolve(cfg)
		if err != nil {
			return nil, err
		}
	}
	if cfg.Password == "" {
		return nil, errors.New("введите пароль SSH")
	}
	res, err := a.orch.InspectWithCompat(ctx, cfg, nil)
	if err != nil || res == nil || res.Passport == nil {
		return res, err
	}
	a.passport = res.Passport
	return res, repo.saveInspection(cfg, res)
}
func (repo *repository) saveInspection(cfg transport.Config, res *orchestrator.InspectionResult) error {
	r := Router{Host: cfg.Host, Port: cfg.Port, Username: cfg.Username, Fingerprint: cfg.Fingerprint, LegacyRSA: cfg.LegacyRSA}
	_, err := repo.access(false, true, func(c *catalog) error {
		var saved *Router
		for i, existing := range c.Routers {
			if existing.label() == r.label() {
				saved = &c.Routers[i]
				break
			}
		}
		if saved == nil {
			r.ID = randomID()
			r.Name = r.Host
			r.Preset = "blocked-only"
			r.Profile = c.Selected
			c.Routers = append(c.Routers, r)
			saved = &c.Routers[len(c.Routers)-1]
		}
		if cfg.Name != "" {
			saved.Name = cfg.Name
		}
		saved.LegacyRSA = cfg.LegacyRSA
		saved.Model = res.Passport.Model
		saved.Firmware = res.Passport.FirmwareVersion
		saved.Checked = time.Now().UTC().Format(time.RFC3339)
		saved.LastStatus = "Не установлен"
		if res.Passport.PermanentInstalled {
			saved.LastStatus = "Обнаружена установка"
		}
		if !res.Passport.IsRoot {
			saved.LastStatus = "Недостаточно прав"
		}
		delete(repo.session, "legacy:"+saved.label())
		if cfg.UseLegacy && !cfg.Remember {
			repo.session["legacy:"+saved.label()] = cfg.Password
		}
		if cfg.Remember {
			blob := repo.protect(saved.ID, saved.label(), cfg.Password)
			if len(blob) == 0 && len(c.Passwords[saved.ID]) > 0 {
				return errLocked
			}
			c.Passwords[saved.ID] = blob
		}
		c.Active = saved.ID
		c.Selected = saved.Profile
		return nil
	})
	return err
}

type Settings struct {
	RouterID string `json:"RouterID"`
	Profile  string `json:"Profile"`
	Preset   string `json:"Preset"`
	Pilot    string `json:"Pilot"`
	Upstream string `json:"Upstream"`
	Name     string `json:"Name"`
}

func (a *App) SaveSettings(s Settings) error {
	if !a.reserveUpdate() {
		return errBusy
	}
	defer a.releaseUpdate()
	repo := a.repo()
	_, err := repo.access(false, true, func(c *catalog) error {
		if s.RouterID != "" {
			r := c.router(s.RouterID)
			if r == nil {
				return errChanged
			}
			r.Profile = s.Profile
			r.Preset = s.Preset
			r.Pilot = s.Pilot
			r.Upstream = s.Upstream
			if s.Name != "" {
				r.Name = s.Name
			}
		}
		c.Active = s.RouterID
		c.Selected = s.Profile
		return nil
	})
	return err
}
func (a *App) ForgetPassword(id string) error {
	if !a.reserveUpdate() {
		return errBusy
	}
	defer a.releaseUpdate()
	repo := a.repo()
	_, err := repo.access(false, true, func(c *catalog) error {
		if c.router(id) == nil {
			return errChanged
		}
		delete(c.Passwords, id)
		delete(repo.session, id+"|"+c.router(id).label())
		delete(repo.session, "legacy:"+c.router(id).label())
		return nil
	})
	return err
}
