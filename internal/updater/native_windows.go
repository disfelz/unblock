package updater

import (
	"debug/pe"
	"path/filepath"
	"runtime"
	"time"
	"unsafe"

	"github.com/disfelz/unblock/internal/releaseauth"
	"golang.org/x/sys/windows"
)

func supported() bool { return runtime.GOARCH == "amd64" && windows.RtlGetVersion().MajorVersion >= 10 }
func authentic(path string) bool {
	// The signer policy is fixed at build time. The two policies never
	// fall back to each other on an invalid signature.
	if projectSigners != "" {
		return releaseauth.Verify(path, projectSigners) == nil
	}
	f, e := pe.Open(path)
	if e != nil {
		return false
	}
	f.Close()
	if f.Machine != pe.IMAGE_FILE_MACHINE_AMD64 {
		return false
	}
	ptr, e := windows.UTF16PtrFromString(path)
	if e != nil {
		return false
	}
	info := &windows.WinTrustFileInfo{Size: uint32(unsafe.Sizeof(windows.WinTrustFileInfo{})), FilePath: ptr}
	data := &windows.WinTrustData{
		Size:     uint32(unsafe.Sizeof(windows.WinTrustData{})),
		UIChoice: windows.WTD_UI_NONE, RevocationChecks: windows.WTD_REVOKE_WHOLECHAIN,
		UnionChoice: windows.WTD_CHOICE_FILE, StateAction: windows.WTD_STATEACTION_VERIFY,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(info),
	}
	err := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	closeErr := windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, data)
	return err == nil && closeErr == nil
}
func lockInstall(dir string) (func(), error) {
	p, e := windows.UTF16PtrFromString(filepath.Join(dir, ".unblock-update.lock"))
	if e != nil {
		return nil, e
	}
	h, e := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if e != nil {
		return nil, e
	}
	return func() { windows.CloseHandle(h) }, nil
}
func parentWait(pid uint32) (func() bool, func(), error) {
	h, e := windows.OpenProcess(windows.SYNCHRONIZE, false, pid)
	if e != nil {
		return nil, nil, e
	}
	return func() bool {
		state, e := windows.WaitForSingleObject(h, 60000)
		return e == nil && state == windows.WAIT_OBJECT_0
	}, func() { windows.CloseHandle(h) }, nil
}
func replaceFile(src, dst string) error {
	a, e := windows.UTF16PtrFromString(src)
	if e != nil {
		return e
	}
	b, e := windows.UTF16PtrFromString(dst)
	if e != nil {
		return e
	}
	// Windows may briefly retain an image mapping after the parent process
	// signals termination. A persistent lock must still abort the update.
	return retrySharing(func() error {
		return windows.MoveFileEx(a, b, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
	}, time.Sleep)
}

func retrySharing(move func() error, sleep func(time.Duration)) error {
	for attempt := 0; ; attempt++ {
		err := move()
		if attempt >= 5 || (err != windows.ERROR_SHARING_VIOLATION && err != windows.ERROR_LOCK_VIOLATION && err != windows.ERROR_ACCESS_DENIED) {
			return err
		}
		sleep((50 * time.Millisecond) << attempt)
	}
}
