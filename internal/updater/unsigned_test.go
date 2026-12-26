package updater

import (
	"net/http"
	"testing"
)

// RC builds may display newer releases, but must stop before fetching metadata or an EXE.
func TestUnsignedBuildIsNotificationOnly(t *testing.T) {
	oldKeys, oldClient := publicKeys, client
	t.Cleanup(func() { publicKeys, client = oldKeys, oldClient })
	publicKeys = ""
	requests := 0
	client = &http.Client{Transport: mock(func(r *http.Request) (*http.Response, error) {
		requests++
		if r.URL.String() != releases+"/latest" {
			t.Fatalf("unexpected download: %s", r.URL)
		}
		return response(200, `{"tag_name":"v1.0.0","body":"test release"}`), nil
	})}
	c, err := Check(t.Context(), "0.1.0-rc.1", false, &Cache{})
	if Trusted() || err == nil || c == nil || c.Version != "1.0.0" || len(c.signed) != 0 || requests != 1 {
		t.Fatalf("unsigned build did not stop after version check: requests=%d error=%v", requests, err)
	}
}
