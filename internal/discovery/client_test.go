package discovery

import "testing"

func TestDetectLocalClientIP(t *testing.T) {
	ip, err := DetectLocalClientIP("127.0.0.1")
	if err != nil || ip != "127.0.0.1" {
		t.Fatalf("loopback source: %q %v", ip, err)
	}
	for _, host := range []string{"example.com", "203.0.113.1", "::1"} {
		if _, err := DetectLocalClientIP(host); err == nil {
			t.Errorf("%s was accepted", host)
		}
	}
}
