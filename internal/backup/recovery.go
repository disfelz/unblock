package backup

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"

	"github.com/disfelz/unblock/internal/probe"
)

// CheckRouteRecoveryBaseline only accepts a matching snapshot with an intact
// and unoccupied policy-routing baseline.
func CheckRouteRecoveryBaseline(dir string, p *probe.DevicePassport) error {
	data, err := readBoundedSnapshot(filepath.Join(dir, "meta.json"), 64<<10)
	if err != nil {
		return errors.New("не удалось прочитать meta.json снимка до пилота")
	}
	var m metadata
	if err := json.Unmarshal(data, &m); err != nil || m.Timestamp.IsZero() || m.Host != p.Host || m.Model != p.Model || m.OSType != p.OSType || m.Firmware != p.FirmwareVersion {
		return errors.New("локальный снимок не соответствует адресу, модели или прошивке роутера")
	}
	for name, selector := range map[string]string{"ip-rule.txt": probe.PilotRuleCollision, "ip-route.txt": probe.PilotRouteCollision} {
		data, err := readBoundedSnapshot(filepath.Join(dir, name), 1<<20)
		if err != nil || len(data) == 0 || fmt.Sprintf("%x", sha256.Sum256(data)) != m.Files[name] {
			return fmt.Errorf("не удалось подтвердить контрольную сумму %s", name)
		}
		if regexp.MustCompile("(?m)" + selector).Match(data) {
			return fmt.Errorf("до пилота уже использовалась таблица 100 или приоритет 11089 (%s)", name)
		}
	}
	return nil
}

func readBoundedSnapshot(name string, limit int64) ([]byte, error) {
	info, err := os.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("недопустимый файл снимка")
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(data)) > limit {
		return nil, errors.New("файл снимка превышает лимит")
	}
	return data, err
}
