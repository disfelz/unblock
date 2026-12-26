package app

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"

	"github.com/disfelz/unblock/internal/domains"
	"github.com/disfelz/unblock/internal/version"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

func (a *App) PreviewDomains(raw string) ([]string, error) {
	if len(raw) > 1<<20 {
		return nil, errors.New("для вставки допустимо до 1 МиБ текста")
	}
	list, bad := domains.ParseText(raw)
	if len(bad) != 0 {
		return nil, errors.New("исправьте недопустимые записи. Нужны домены ASCII или адреса HTTP(S) без пароля")
	}
	return domains.NormalizeSuffixes(list)
}

func (a *App) saveReport(name, ext string, data []byte) (bool, error) {
	if !a.reserveUpdate() {
		return false, errBusy
	}
	defer a.releaseUpdate()
	file, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{
		Title: "Сохранить файл", DefaultFilename: name + ext,
		Filters: []runtime.FileFilter{{DisplayName: strings.ToUpper(ext[1:]), Pattern: "*" + ext}},
	})
	if err != nil || file == "" {
		return false, err
	}
	if filepath.Ext(file) == "" {
		file += ext
	}
	if !strings.EqualFold(filepath.Ext(file), ext) {
		return false, errors.New("проверьте расширение файла")
	}
	if err := domains.AtomicWrite(file, data); err != nil {
		return false, errors.New("не удалось сохранить файл. Выберите доступную папку")
	}
	return true, nil
}
func (a *App) ExportDomains(list []string) (bool, error) {
	valid, err := domains.NormalizeSuffixes(list)
	if err != nil {
		return false, err
	}
	return a.saveReport("unblock-domains", ".txt", []byte(strings.Join(valid, "\n")+"\n"))
}

// A report deliberately admits no arbitrary strings from the router or the UI.
type ReportMetrics struct {
	Installed      bool
	Root           bool
	Tun            bool
	IPSet          bool
	RAM            int
	Available      *int
	FreeTmp        int
	FreePersistent int
	Service        *bool
	DNS            *bool
	Direct         *bool
	Tunnel         *bool
	TunnelDNS      *bool
	Rules          *bool
	Autostart      *bool
}

func reportJSON(m ReportMetrics) ([]byte, error) {
	return json.MarshalIndent(struct {
		Version string
		ReportMetrics
	}{version.Current, m}, "", "  ")
}
func (a *App) ExportDiagnostics(m ReportMetrics) (bool, error) {
	data, err := reportJSON(m)
	if err != nil {
		return false, err
	}
	return a.saveReport("unblock-diagnostics", ".json", data)
}
