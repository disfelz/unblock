package orchestrator

import (
	"strings"
	"testing"
)

func TestRouterHTTPSNotices(t *testing.T) {
	const codes = "service_running=1\ndirect_curl_code=60\ndns_probe_code=0\ntunnel_curl_code=60\ntunnel_dns_curl_code=0\ntunnel_http_proxy_code=60\ndns_ok=1\ntunnel_dns_ok=1\n"
	old := healthReport(codes + "direct_https_ok=0\ntunnel_https_ok=0\n")
	if healthyHTTPS(old) || len(old.ProbeNotices) != 3 || !strings.Contains(old.ProbeNotices[0], "example.com") || !strings.Contains(old.ProbeNotices[1], "curl 60") {
		t.Fatalf("legacy result: %+v", old)
	}
	now := healthReport(codes + "direct_https_ok=1\ntunnel_https_ok=1\ndirect_fallback_curl_code=0\ntunnel_fallback_curl_code=0\ndirect_fallback_http_status=200\ntunnel_fallback_http_status=200\nrouter_epoch=1000\ntrace=private\ndirect_fallback_http_status=private\ntunnel_fallback_curl_code=private\n")
	msg := strings.Join(now.ProbeNotices, " ")
	if !healthyHTTPS(now) || strings.Count(msg, "1.1.1.1") != 2 || !strings.Contains(msg, "NTP") || strings.Contains(msg+now.RawDetails, "private") || strings.Contains(now.RawDetails, "epoch") {
		t.Fatalf("new result: %+v", now)
	}
	mixed := healthReport("direct_curl_code=77\ntunnel_curl_code=35\ntunnel_fallback_curl_code=0\ntunnel_fallback_http_status=302\ntunnel_https_ok=0\n")
	msg = strings.Join(mixed.ProbeNotices, " ")
	if !strings.Contains(msg, "прочитать") || !strings.Contains(msg, "согласовать TLS") || !strings.Contains(msg, "302") || healthyHTTPS(mixed) {
		t.Fatalf("mixed error: %+v", mixed)
	}
}
