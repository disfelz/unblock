package singbox

import (
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
)

func TestProfileComparisonAndStrictQuery(t *testing.T) {
	const base = "vless://123e4567-e89b-12d3-a456-426614174000@TEST.example:443?security=tls"
	a, err := NormalizeProfile(base + "&type=tcp#Test")
	if err != nil {
		t.Fatal(err)
	}
	b, err := NormalizeProfile(strings.ReplaceAll(base, "TEST", "test") + "#%D0%90")
	if err != nil || !reflect.DeepEqual(a, b) {
		t.Error("name affected identity")
	}
	c, _ := NormalizeProfile(base + "&type=ws&path=%2Fa")
	if reflect.DeepEqual(a, c) {
		t.Error("different transport merged")
	}
	for _, v := range []string{"&fp=secret-test", "&type=tcp&path=secret-test", "&pbk=secret-test", "&type=ws&flow=xtls-rprx-vision", "&serviceName=t", "&alpn=h2%2C", "&foo=secret-test", "&fp=a&fp=b", "#bad%zz", "&sni=999.2.3.4", "&sni=%0D%0A"} {
		if _, err := NormalizeProfile(base + v); err == nil || strings.Contains(err.Error(), "secret-test") || strings.Contains(err.Error(), "123e4567") {
			t.Errorf("accepted or exposed secret in case %q", v)
		}
	}
	key := base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("x", 32)))
	reality := strings.TrimSuffix(base, "tls") + "reality&sni=test.example&fp=chrome&pbk=" + key + "&alpn=h2&sid="
	for _, v := range []string{"1", "GG", strings.Repeat("a", 18)} {
		if _, err := NormalizeProfile(reality + v); err == nil {
			t.Error("invalid sid")
		}
	}
	obj, err := NormalizeProfile(reality + "ab")
	if err != nil || obj["tls"].(object)["alpn"] == nil {
		t.Error("ALPN dropped")
	}
}
func TestWireGuardOffline(t *testing.T) {
	k := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("z", 32)))
	ini := "[Interface]\nPrivateKey=" + k + "\nAddress=10.4.0.2/32\n[Peer]\nPublicKey=" + k + "\nAllowedIPs=0.0.0.0/0\nEndpoint=TEST.example:51820"
	obj, err := NormalizeProfile(ini)
	if err != nil || obj["server"] != "test.example" || obj["server_port"] != 51820 {
		t.Fatal(err)
	}
	for _, v := range []string{"PostUp=secret-test", "DNS=1.1.1.1", "PreDown=foo"} {
		if _, err := NormalizeProfile(strings.Replace(ini, "[Peer]", v+"\n[Peer]", 1)); err == nil {
			t.Error("unsupported field accepted")
		}
	}
}
