package updater

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/disfelz/unblock/internal/version"
)

var stageName = regexp.MustCompile(`^\.unblock-ota-[0-9]{1,20}$`)

const pending = ".unblock-update-pending"

var busy = errors.New("Установка заблокирована. Закройте другие экземпляры или проверьте подпись Windows и права доступа к программе.")

func copyFile(src, dst string) error {
	f, e := os.Open(src)
	if e != nil {
		return e
	}
	defer f.Close()
	return create(dst, func(w io.Writer) error { _, e := io.Copy(w, f); return e })
}
func identical(a, b string) bool {
	first, e := readLimited(a, maxSize)
	if e != nil {
		return false
	}
	second, e := readLimited(b, maxSize)
	return e == nil && bytes.Equal(first, second)
}
func signal(path, token string) error {
	return create(path, func(w io.Writer) error { _, e := io.WriteString(w, token); return e })
}
func signalled(path, token string) bool {
	b, e := readLimited(path, 128)
	return e == nil && string(b) == token
}
func (s *Stage) Start() error { return s.start(authentic) }
func (s *Stage) start(check func(string) bool) error {
	exe, e := os.Executable()
	if e != nil {
		return busy
	}
	helper := filepath.Join(s.dir, "helper.exe")
	if copyFile(exe, helper) != nil || !identical(exe, helper) || !check(helper) {
		return busy
	}
	cmd := exec.Command(helper, "--ota-helper", strconv.Itoa(os.Getpid()), s.version)
	cmd.Dir = s.dir
	if cmd.Start() != nil {
		return busy
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timeout := time.NewTimer(45 * time.Second)
	defer timeout.Stop()
	for {
		select {
		case <-done:
			return busy
		case <-timeout.C:
			cmd.Process.Kill()
			<-done
			return busy
		case <-time.After(100 * time.Millisecond):
			if signalled(filepath.Join(s.dir, "ready"), s.version) {
				return nil
			}
		}
	}
}

// Helper is called before Wails (and before the GUI single-instance lock).
// No directory, URL, shell command or executable path is accepted from argv.
func Helper() bool { return helper(version.Current, authentic) }
func helper(current string, check func(string) bool) bool {
	if len(os.Args) < 2 || os.Args[1] != "--ota-helper" {
		return false
	}
	if len(os.Args) != 4 || !supported() {
		return true
	}
	exe, e := os.Executable()
	if e != nil {
		return true
	}
	dir := filepath.Dir(exe)
	pid, e := strconv.ParseUint(os.Args[2], 10, 32)
	if e != nil || pid == 0 || filepath.Base(exe) != "helper.exe" || !stageName.MatchString(filepath.Base(dir)) {
		return true
	}
	target := filepath.Join(filepath.Dir(dir), binaryName)
	if !identical(exe, target) || !check(exe) {
		return true
	}
	unlock, e := lockInstall(filepath.Dir(dir))
	if e != nil {
		return true
	}
	defer unlock()
	wait, closeHandle, e := parentWait(uint32(pid))
	if e != nil {
		return true
	}
	defer closeHandle()
	s := Stage{dir: dir, version: os.Args[3]}
	if s.prepare(current, check) != nil {
		return true
	}
	if signal(filepath.Join(dir, "ready"), s.version) != nil || !wait() {
		return true
	}
	if !identical(exe, target) {
		return true
	}
	if s.swap(target, restart) != nil && identical(exe, target) {
		cmd := exec.Command(target, "--ota-rollback")
		cmd.Dir = filepath.Dir(target)
		_ = cmd.Start()
	}
	return true
}
func (s *Stage) prepare(current string, check func(string) bool) error {
	data, e := readLimited(filepath.Join(s.dir, Metadata), 4096)
	if e != nil {
		return invalid
	}
	m, e := verify(data, current, s.version, true)
	if e != nil {
		return e
	}
	raw, e := readLimited(filepath.Join(s.dir, Asset), m.Size)
	if e != nil || int64(len(raw)) != m.Size || digest(raw) != m.SHA256 {
		return invalid
	}
	next := filepath.Join(s.dir, "next.exe")
	h := sha256.New()
	if e = create(next, func(w io.Writer) error { return unpack(raw, io.MultiWriter(w, h)) }); e != nil {
		return e
	}
	s.nextHash = hex.EncodeToString(h.Sum(nil))
	if !check(next) {
		return invalid
	}
	return nil
}

func (s *Stage) matches(path string) bool {
	info, e := os.Lstat(path)
	if e != nil || !info.Mode().IsRegular() {
		return false
	}
	b, e := readLimited(path, maxSize)
	return e == nil && digest(b) == s.nextHash
}

// The backup is complete and synced before the atomic same-volume replace.
// Keep the backup even after success. An interrupted update suppresses auto-retry.
func (s *Stage) swap(target string, start func(string, *Stage) bool) error {
	backup := filepath.Join(s.dir, "previous.exe")
	marker := filepath.Join(filepath.Dir(target), pending)
	if copyFile(target, backup) != nil || !identical(backup, target) {
		return diskError
	}
	if signal(marker, s.version) != nil {
		// A previous failed attempt suppresses auto-install in Startup.
		// Allow an explicit retry while holding the exclusive install lock.
		st, err := os.Lstat(marker)
		if err != nil || !st.Mode().IsRegular() {
			return busy
		}
		old, err := readLimited(marker, 128)
		if _, ok := parse(string(old)); err != nil || !ok {
			return busy
		}
	}
	next := filepath.Join(s.dir, "next.exe")
	if !s.matches(next) {
		return invalid
	}
	if replaceFile(next, target) != nil {
		return busy
	}
	if s.matches(target) && start(target, s) {
		os.Remove(marker)
		for _, f := range []string{"ready", "started", Asset, Metadata} {
			os.Remove(filepath.Join(s.dir, f))
		}
		return nil
	}
	restored := filepath.Join(s.dir, "restore.exe")
	if copyFile(backup, restored) != nil || !identical(backup, restored) || replaceFile(restored, target) != nil {
		return diskError
	}
	return errors.New("Новая версия не запустилась. Восстановлена предыдущая версия.")
}
func restart(target string, s *Stage) bool {
	cmd := exec.Command(target, "--ota-confirm", filepath.Base(s.dir))
	cmd.Dir = filepath.Dir(target)
	if cmd.Start() != nil {
		return false
	}
	done := make(chan struct{})
	go func() { _ = cmd.Wait(); close(done) }()
	timeout := time.NewTimer(time.Minute)
	defer timeout.Stop()
	for {
		select {
		case <-done:
			return false
		case <-timeout.C:
			_ = cmd.Process.Kill()
			<-done
			return false
		case <-time.After(100 * time.Millisecond):
			if signalled(filepath.Join(s.dir, "started"), s.version) {
				return true
			}
		}
	}
}

// Startup runs once, after the React bridge has mounted.
func Startup() string {
	exe, e := os.Executable()
	if e != nil {
		return "Не удалось проверить путь приложения."
	}
	dir := filepath.Dir(exe)
	if len(os.Args) == 3 && os.Args[1] == "--ota-confirm" && stageName.MatchString(os.Args[2]) {
		stage := filepath.Join(dir, os.Args[2])
		if signalled(filepath.Join(stage, "ready"), version.Current) && signal(filepath.Join(stage, "started"), version.Current) == nil {
			return "Обновление установлено."
		}
		return "Не удалось подтвердить запуск обновления."
	}
	if len(os.Args) == 2 && os.Args[1] == "--ota-rollback" {
		return "Не удалось запустить обновление. Работает предыдущая версия. Проверьте права, свободное место и антивирус."
	}
	if strings.EqualFold(filepath.Base(exe), binaryName) {
		if _, e := os.Lstat(filepath.Join(dir, pending)); !os.IsNotExist(e) {
			return "Предыдущая установка не завершилась. Автоустановка приостановлена. Проверьте резервную копию (см. docs/OTA.md)."
		}
	}
	return ""
}
