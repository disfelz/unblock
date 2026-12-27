package drivers

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestVerifiedHTTPSFallback(t *testing.T) {
	sh := os.Getenv("UNBLOCK_TEST_SH")
	if sh == "" {
		sh, _ = exec.LookPath("sh")
	}
	if sh == "" {
		t.Skip("POSIX test shell unavailable")
	}
	// Repeat the RA72 results. Verify the options passed to curl on each
	// route, including an explicit proxy exclusion for the direct request.
	const stubs = `
BASE=/data/unblock
sleep() { :; }
readlink() { printf /data/unblock/sing-box; }
timeout() { return 0; }
nslookup() { return 0; }
curl() {
    [ "$1" = -q ] || return 92
    case " $* " in *" --insecure "*|*" -k "*|*" --proxy-insecure "*) return 93 ;; esac
    case "$*" in
        *'dns-query'*) return 0 ;;
        *'https://example.com/') printf 000; return "$PRIMARY" ;;
        *'https://1.1.1.1/cdn-cgi/trace')
            case "$*" in
                *'--noproxy * https://1.1.1.1/'*) printf '%s' "$DIRECT_HTTP"; return "$DIRECT_CODE" ;;
                *'--noproxy  --socks5-hostname 127.0.0.1:17893 https://1.1.1.1/'*) printf '%s' "$TUNNEL_HTTP"; return "$TUNNEL_CODE" ;;
                *) return 94 ;;
            esac ;;
        *) return 95 ;;
    esac
}
`
	for _, tc := range []struct{ name, primary, dc, dh, tc, th, dok, tok string }{
		{"RA72", "60", "0", "200", "0", "200", "1", "1"},
		{"both reject", "60", "60", "000", "60", "000", "0", "0"},
		{"wrong status", "60", "0", "302", "0", "204", "0", "0"},
		{"tunnel timeout", "35", "0", "200", "28", "000", "1", "0"},
		{"direct expired", "51", "60", "000", "0", "200", "0", "1"},
		{"unreadable CA", "77", "", "", "", "", "0", "0"},
		{"connect failure", "7", "", "", "", "", "0", "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := exec.Command(sh, "-s")
			c.Env = append(os.Environ(), "PRIMARY="+tc.primary, "DIRECT_HTTP="+tc.dh, "DIRECT_CODE="+tc.dc, "TUNNEL_HTTP="+tc.th, "TUNNEL_CODE="+tc.tc)
			c.Stdin = strings.NewReader(stubs + verifyScript)
			out, err := c.CombinedOutput()
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			result := map[string]string{}
			for _, line := range strings.Split(string(out), "\n") {
				k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
				result[k] = v
			}
			for k, v := range map[string]string{
				"direct_curl_code": tc.primary, "tunnel_curl_code": tc.primary, "tunnel_http_proxy_code": tc.primary,
				"dns_probe_code": "0", "tunnel_dns_curl_code": "0", "direct_https_ok": tc.dok, "tunnel_https_ok": tc.tok,
				"direct_fallback_curl_code": tc.dc, "tunnel_fallback_curl_code": tc.tc,
			} {
				if result[k] != v {
					t.Errorf("%s want %q, got %q: %s", k, v, result[k], out)
				}
			}
		})
	}
}
