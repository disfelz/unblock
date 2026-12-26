package app

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDiagnosticAllowList(t *testing.T) {
	const sentinel = "secret-for-negative-test"
	var m ReportMetrics
	if err := json.Unmarshal([]byte(`{"Root":true,"Host":"192.168.10.90","PrivateKey":"secret-for-negative-test","Profile":"trojan://secret-for-negative-test@server.invalid","Password":"secret-for-negative-test","UUID":"123e4567-e89b-12d3-a456-426614174000"}`), &m); err != nil {
		t.Fatal(err)
	}
	data, err := reportJSON(m)
	if err != nil || !m.Root {
		t.Fatal(err)
	}
	for _, part := range []string{sentinel, "192.168", "server.invalid", "123e4567", "trojan://"} {
		if strings.Contains(string(data), part) {
			t.Fatal("diagnostics leak")
		}
	}
}
