package updater

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/disfelz/unblock/internal/version"
	"golang.org/x/sys/windows"
)

// Only the synthetic child, copied from this test binary, takes this path.
func TestMain(m *testing.M) {
	if len(os.Args) >= 2 && os.Getenv("UNBLOCK_TEST_UPDATE_CHILD") == "chain" {
		// Only this test executable accepts an ephemeral test key or mock trust.
		publicKeys = os.Getenv("UNBLOCK_TEST_EPHEMERAL")
		mockTrust := func(string) bool { return true }
		switch os.Args[1] {
		case "--mock-ota-app":
			stage := Stage{dir: os.Getenv("UNBLOCK_TEST_STAGE"), version: version.Current}
			if stage.start(mockTrust) != nil {
				os.Exit(5)
			}
			os.Exit(0)
		case "--ota-helper":
			if !helper("0.0.1", mockTrust) {
				os.Exit(6)
			}
			os.Exit(0)
		case "--ota-confirm":
			if os.Getenv("UNBLOCK_TEST_CRASH") == "1" {
				os.Exit(7)
			}
			if Startup() != "Обновление установлено." {
				os.Exit(8)
			}
			for i := 0; i < 200; i++ {
				if _, err := os.Stat(pending); os.IsNotExist(err) {
					if signal("finished", "new") != nil {
						os.Exit(9)
					}
					os.Exit(0)
				}
				time.Sleep(50 * time.Millisecond)
			}
			os.Exit(10)
		case "--ota-rollback":
			if !strings.Contains(Startup(), "предыдущая") || signal("finished", "old") != nil {
				os.Exit(11)
			}
			os.Exit(0)
		}
	}
	if len(os.Args) == 3 && os.Args[1] == "--ota-confirm" && os.Getenv("UNBLOCK_TEST_UPDATE_CHILD") == "yes" {
		if Startup() != "Обновление установлено." {
			os.Exit(3)
		}
		// Wait until the helper has observed the signal before simulating normal exit.
		for i := 0; i < 100; i++ {
			if _, e := os.Stat(pending); os.IsNotExist(e) {
				os.Exit(0)
			}
			windows.SleepEx(50, false)
		}
		os.Exit(4)
	}
	os.Exit(m.Run())
}
func TestWindowsSwap(t *testing.T) {
	k := key(t)
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(exe)
	if e != nil {
		t.Fatal(e)
	}
	raw := archive(t, binaryName, 0700, b)
	signed, e := Sign(version.Current, raw, k)
	if e != nil {
		t.Fatal(e)
	}
	for _, mode := range []string{"success", "crash", "locked"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			t.Setenv("UNBLOCK_TEST_UPDATE_CHILD", "yes")
			t.Setenv("APPDATA", root)
			t.Setenv("LOCALAPPDATA", root)
			target := filepath.Join(root, binaryName)
			profile := filepath.Join(root, "fake-vault")
			write(t, target, []byte("previous"))
			write(t, profile, []byte("synthetic"))
			dir, e := os.MkdirTemp(root, ".unblock-ota-")
			if e != nil {
				t.Fatal(e)
			}
			s := &Stage{dir: dir, version: version.Current}
			write(t, filepath.Join(dir, Asset), raw)
			write(t, filepath.Join(dir, Metadata), signed)
			if e = s.prepare("0.0.1", func(string) bool { return true }); e != nil {
				t.Fatal(e)
			}
			if e = signal(filepath.Join(dir, "ready"), s.version); e != nil {
				t.Fatal(e)
			}
			unlock, e := lockInstall(root)
			if e != nil {
				t.Fatal(e)
			}
			defer unlock()
			if release, e := lockInstall(root); e == nil {
				release()
				t.Fatal("concurrent update")
			}
			if mode == "locked" {
				ptr, e := windows.UTF16PtrFromString(target)
				if e != nil {
					t.Fatal(e)
				}
				h, e := windows.CreateFile(ptr, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
				if e != nil {
					t.Fatal(e)
				}
				defer windows.CloseHandle(h)
			}
			start := restart
			if mode == "crash" {
				start = func(string, *Stage) bool { return false }
			}
			e = s.swap(target, start)
			if mode == "success" {
				if e != nil || !identical(exe, target) {
					t.Fatal("restart", e)
				}
			} else if e == nil || !signalled(target, "previous") {
				t.Fatal("rollback", e)
			}
			if !signalled(filepath.Join(dir, "previous.exe"), "previous") || !signalled(profile, "synthetic") {
				t.Fatal("backup or profile modified")
			}
		})
	}
}

// Exercise the real child process boundary, Windows handles, signed ZIP,
// helper, restart acknowledgement and rollback. Authenticode is mocked.
func TestHelperProcessChain(t *testing.T) {
	k := key(t)
	exe, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(exe)
	if e != nil {
		t.Fatal(e)
	}
	raw := archive(t, binaryName, 0700, b)
	signed, e := Sign(version.Current, raw, k)
	if e != nil {
		t.Fatal(e)
	}
	for _, crash := range []string{"0", "1"} {
		t.Run("crash="+crash, func(t *testing.T) {
			root := t.TempDir()
			dir, e := os.MkdirTemp(root, ".unblock-ota-")
			if e != nil {
				t.Fatal(e)
			}
			target := filepath.Join(root, binaryName)
			// A PE overlay distinguishes the old fixture from the new fixture.
			old := append(bytes.Clone(b), []byte("synthetic previous build")...)
			write(t, target, old)
			write(t, filepath.Join(dir, Asset), raw)
			write(t, filepath.Join(dir, Metadata), signed)
			write(t, filepath.Join(root, "fake-vault"), []byte("untouched"))
			ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, target, "--mock-ota-app")
			cmd.Dir = root
			cmd.Env = append(os.Environ(), "UNBLOCK_TEST_UPDATE_CHILD=chain", "UNBLOCK_TEST_EPHEMERAL="+publicKeys, "UNBLOCK_TEST_STAGE="+dir, "UNBLOCK_TEST_CRASH="+crash, "APPDATA="+root, "LOCALAPPDATA="+root)
			if e = cmd.Run(); e != nil {
				t.Fatal(e)
			}
			expected := "new"
			want := b
			if crash == "1" {
				expected = "old"
				want = old
			}
			result := filepath.Join(root, "finished")
			for !signalled(result, expected) {
				if signalled(result, "old") && expected == "new" {
					t.Fatal("helper unexpectedly rolled back a healthy build")
				}
				if signalled(result, "new") && expected == "old" {
					t.Fatal("helper accepted a crashed build")
				}
				select {
				case <-ctx.Done():
					files, _ := os.ReadDir(dir)
					t.Fatalf("child did not finish: stage=%v pending=%t", files, signalled(filepath.Join(root, pending), version.Current))
				case <-time.After(100 * time.Millisecond):
				}
			}
			for path, content := range map[string][]byte{target: want, filepath.Join(dir, "previous.exe"): old, filepath.Join(root, "fake-vault"): []byte("untouched")} {
				data, e := os.ReadFile(path)
				if e != nil || !bytes.Equal(content, data) {
					t.Fatal("wrong content", path, e)
				}
			}
		})
	}
}

func TestTransientWindowsSharing(t *testing.T) {
	for _, tc := range []struct {
		stop  int
		issue error
		calls int
		want  error
	}{
		{3, windows.ERROR_SHARING_VIOLATION, 3, nil},
		{2, windows.ERROR_ACCESS_DENIED, 2, nil},
		{0, windows.ERROR_LOCK_VIOLATION, 6, windows.ERROR_LOCK_VIOLATION},
		{0, windows.ERROR_DISK_FULL, 1, windows.ERROR_DISK_FULL},
	} {
		n := 0
		err := retrySharing(func() error {
			n++
			if n == tc.stop {
				return nil
			}
			return tc.issue
		}, func(time.Duration) {})
		if err != tc.want || n != tc.calls {
			t.Fatalf("calls=%d result=%v want=%+v", n, err, tc)
		}
	}
}
