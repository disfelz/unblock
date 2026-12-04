package probe

import (
	"reflect"
	"testing"
)

func TestRouterNetworkCapabilities(t *testing.T) {
	for _, tc := range []struct {
		version, sockets, addr string
		protocols              []string
	}{
		{"Protocols: dict file ftp http https telnet tftp", "1601A8C0:0035", "192.168.1.22", []string{"http", "https"}},
		{"Protocols: http https socks5", "00000000:0035 1601A8C0:0035", "127.0.0.1", []string{"http", "https", "socks5"}},
		{"Protocols: file", "1670A8C0:0035", "", nil},
	} {
		if got := curlProtocols(tc.version); !reflect.DeepEqual(got, tc.protocols) {
			t.Errorf("protocols: %v", got)
		}
		if got := dnsListenAddr(tc.sockets, "192.168.1.22", "192.168.1.22"); got != tc.addr {
			t.Errorf("address: %q", got)
		}
	}
	sample := localRouteSample("local   192.168.1.1 dev br-lan proto kernel scope host\nbroadcast 192.168.1.255 dev br-lan\nnot a route")
	if len(sample) != 2 || sample[0] != "local 192.168.1.1 dev br-lan proto kernel scope host" {
		t.Fatalf("sample: %v", sample)
	}
}

func TestLocalRouteSampleRedactsWAN(t *testing.T) {
	raw := "local 198.51.100.40/32 dev pppoe-wan scope host src 203.0.113.9\n" +
		"broadcast 169.254.255.255 dev eth0 src 169.254.1.1 pref 127.0.0.1 via 10.1.2.3\n" +
		"local 192.168.1.1 dev br-lan"
	want := []string{
		"local redacted-wan/32 dev pppoe-wan scope host src redacted-wan",
		"broadcast 169.254.255.255 dev eth0 src 169.254.1.1 pref 127.0.0.1 via 10.1.2.3",
	}
	if got := localRouteSample(raw); !reflect.DeepEqual(got, want) {
		t.Fatalf("sample = %v, want %v", got, want)
	}
}
