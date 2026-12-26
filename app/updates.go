package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/disfelz/unblock/internal/updater"
	"github.com/disfelz/unblock/internal/version"
	wails "github.com/wailsapp/wails/v2/pkg/runtime"
)

type UpdateStatus struct {
	Current       string `json:"current"`
	Auto          bool   `json:"auto"`
	Preview       bool   `json:"preview"`
	Version       string `json:"version"`
	Notes         string `json:"notes"`
	Message       string `json:"message"`
	Running       bool   `json:"running"`
	Ready         bool   `json:"ready"`
	Installing    bool   `json:"installing"`
	Progress      int    `json:"progress"`
	Disabled      bool   `json:"disabled"`
	Trusted       bool   `json:"trusted"`
	ProjectSigned bool   `json:"projectSigned"`
}
type updateState struct {
	sync.Mutex
	once      sync.Once
	status    UpdateStatus
	path      string
	cache     updater.Cache
	candidate *updater.Candidate
	cancel    context.CancelFunc
}
type updatePrefs struct {
	Schema  int
	Auto    *bool
	Preview bool
	Cache   updater.Cache
}

var settingsError = errors.New("Не удалось сохранить параметры обновлений. Проверьте доступ к папке приложения.")

func (u *updateState) save(auto, preview bool) error {
	data, e := json.Marshal(updatePrefs{1, &auto, preview, u.cache})
	if e != nil || u.path == "" {
		return settingsError
	}
	dir := filepath.Dir(u.path)
	if os.MkdirAll(dir, 0700) != nil {
		return settingsError
	}
	f, e := os.CreateTemp(dir, ".updates-*")
	if e != nil {
		return settingsError
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(data); e == nil {
		e = f.Sync()
	}
	if err := f.Close(); err != nil || e != nil || os.Rename(f.Name(), u.path) != nil {
		return settingsError
	}
	return nil
}
func (a *App) UpdateStatus() UpdateStatus {
	u := &a.updates
	u.once.Do(func() {
		u.Lock()
		defer u.Unlock()
		s := &u.status
		*s = UpdateStatus{Current: version.Current, Auto: true, Trusted: updater.Trusted(), ProjectSigned: updater.ProjectSigned(), Progress: -1}
		message := updater.Startup()
		if runtime.GOOS != "windows" || runtime.GOARCH != "amd64" || os.Getenv("UNBLOCK_DISABLE_UPDATES") == "1" {
			s.Auto = false
			s.Disabled = true
			s.Message = "Обновления отключены в этой среде."
			return
		}
		dir, e := os.UserConfigDir()
		if e != nil {
			s.Auto = false
			s.Disabled = true
			s.Message = settingsError.Error()
			return
		}
		u.path = filepath.Join(dir, "unblock", "updates-v1.json")
		data, e := os.ReadFile(u.path)
		if !os.IsNotExist(e) {
			var p updatePrefs
			if e != nil || len(data) > 65536 || json.Unmarshal(data, &p) != nil || p.Schema != 1 || p.Auto == nil {
				s.Auto = false
				s.Disabled = true
				s.Message = "Не удалось прочитать updates-v1.json. Сохраните копию и восстановите настройки."
				return
			}
			s.Auto = *p.Auto
			s.Preview = p.Preview
			u.cache = p.Cache
		}
		if message != "" {
			s.Message = message
			return
		}
		u.begin(a, s.Auto, nil)
	})
	u.Lock()
	defer u.Unlock()
	return u.status
}
func (a *App) ConfigureUpdates(auto, preview bool) error {
	u := &a.updates
	u.Lock()
	defer u.Unlock()
	s := &u.status
	if u.path == "" || s.Disabled || s.Installing {
		return settingsError
	}
	if e := u.save(auto, preview); e != nil {
		return e
	}
	if s.Running {
		u.cancel()
	}
	s.Auto = auto
	s.Preview = preview
	s.Ready = false
	s.Version = ""
	s.Notes = ""
	s.Message = "Параметры сохранены. Изменения вступят в силу при следующей проверке."
	return nil
}

// A manual check never implicitly installs. Installation requires the exact
// version shown to the user or a startup check with automatic updates enabled.
func (a *App) CheckUpdates(installVersion string) error {
	u := &a.updates
	u.Lock()
	defer u.Unlock()
	s := &u.status
	if u.path == "" || s.Disabled || s.Running {
		return errors.New("Проверка уже выполняется или недоступна.")
	}
	var candidate *updater.Candidate
	if installVersion != "" {
		if !s.Ready || s.Version != installVersion || u.candidate == nil {
			return errors.New("Проверьте обновления ещё раз.")
		}
		candidate = u.candidate
	}
	u.begin(a, candidate != nil, candidate)
	return nil
}
func (a *App) CancelUpdate() {
	u := &a.updates
	u.Lock()
	defer u.Unlock()
	if u.status.Running && !u.status.Installing {
		u.cancel()
	}
}

func (u *updateState) begin(a *App, install bool, candidate *updater.Candidate) {
	ctx, cancel := context.WithCancel(a.ctx)
	u.cancel = cancel
	s := &u.status
	s.Running = true
	s.Ready = false
	s.Progress = -1
	s.Message = "Проверяем обновления…"
	if candidate == nil {
		s.Version = ""
		s.Notes = ""
	}
	preview, cache := s.Preview, u.cache
	go func() {
		defer cancel()
		var err error
		defer func() {
			u.Lock()
			defer u.Unlock()
			if s.Installing {
				return
			}
			s.Running = false
			s.Progress = -1
			if ctx.Err() != nil {
				s.Message = "Проверка или загрузка отменена."
			} else if err != nil {
				s.Message = err.Error()
			}
		}()
		if candidate == nil {
			candidate, err = updater.Check(ctx, version.Current, preview, &cache)
			u.Lock()
			if ctx.Err() != nil {
				u.Unlock()
				return
			}
			u.cache = cache
			if candidate != nil || err == nil {
				if saveErr := u.save(s.Auto, preview); saveErr != nil && err == nil {
					err = saveErr
				}
			}
			if candidate != nil {
				s.Version = candidate.Version
				s.Notes = candidate.Notes
			}
			if err == nil && candidate == nil {
				s.Message = "Более новой версии нет."
			}
			u.Unlock()
			if err != nil || candidate == nil {
				return
			}
		}
		u.Lock()
		if ctx.Err() != nil {
			u.Unlock()
			return
		}
		u.candidate = candidate
		if !install {
			s.Ready = true
			s.Message = "Обновление доступно."
			u.Unlock()
			return
		}
		s.Message = "Загрузка и проверка обновления…"
		u.Unlock()
		var stage *updater.Stage
		stage, err = candidate.Download(ctx, func(progress int) { u.Lock(); s.Progress = progress; u.Unlock() })
		if err != nil {
			return
		}
		defer func() {
			if stage != nil {
				stage.Discard()
			}
		}()
		u.Lock()
		s.Message = "Программа перезапустится после завершения операций. Можно отменить."
		u.Unlock()
		for {
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
			if a.reserveUpdate() {
				break
			}
		}
		u.Lock()
		if ctx.Err() != nil {
			u.Unlock()
			a.releaseUpdate()
			return
		}
		s.Installing = true
		s.Message = "Проверяем подпись Windows перед перезапуском…"
		u.Unlock()
		if err = stage.Start(); err != nil {
			a.releaseUpdate()
			u.Lock()
			s.Installing = false
			u.Unlock()
			return
		}
		stage = nil
		wails.Quit(a.ctx)
	}()
}
