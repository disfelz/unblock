package signing

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/disfelz/unblock/internal/releaseauth"
)

func TestRealPE(t *testing.T) {
	src, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	k, c, err := Issue("UNBLOCK temporary test signer")
	if err != nil {
		t.Fatal(err)
	}
	pin := releaseauth.Fingerprint(c)
	dst := filepath.Join(t.TempDir(), "signed.exe")
	if err = Sign(t.Context(), src, dst, k, c); err != nil {
		t.Fatal(err)
	}
	wrong := strings.Repeat("0", 64)
	if releaseauth.Verify(src, pin) == nil || releaseauth.Verify(dst, wrong) == nil ||
		releaseauth.Verify(dst, "") == nil || releaseauth.Verify(dst, pin+",invalid") == nil {
		t.Fatal("untrusted publisher accepted")
	}
	if err = releaseauth.Verify(dst, wrong+","+pin); err != nil {
		t.Fatal("rotation", err)
	}
	data, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	data[len(data)/2] ^= 1
	if err = os.WriteFile(dst, data, 0600); err != nil {
		t.Fatal(err)
	}
	if releaseauth.Verify(dst, pin) == nil {
		t.Fatal("modified file accepted")
	}
}
