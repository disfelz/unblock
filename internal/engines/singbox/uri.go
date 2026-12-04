package singbox

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var uuidPattern = regexp.MustCompile(`^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$`)
var hostLabel = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

func validHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Is4()
	}
	if len(host) > 253 || host == "" {
		return false
	}
	for _, l := range strings.Split(host, ".") {
		if !hostLabel.MatchString(l) {
			return false
		}
	}
	return true
}

func decode64(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, err := enc.Strict().DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("некорректное поле Base64")
}

func ParseProxyURI(raw string) (object, error) {
	const invalid = "некорректная ссылка прокси"
	raw = strings.TrimSpace(raw)
	if len(raw) > 8192 {
		return nil, errors.New(invalid)
	}
	if strings.HasPrefix(strings.ToLower(raw), "ss://") {
		return parseSS(raw[5:])
	}
	u, err := url.Parse(raw)
	if err != nil || u.User == nil || !validHost(u.Hostname()) || (u.Path != "" && u.Path != "/") {
		return nil, errors.New(invalid)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, errors.New(invalid)
	}
	for _, values := range q {
		if len(values) != 1 {
			return nil, errors.New("параметр ссылки повторяется")
		}
	}
	for _, name := range []string{"insecure", "allowInsecure", "allow_insecure", "skip-cert-verify"} {
		if v := q.Get(name); v != "" && v != "0" && v != "false" {
			return nil, errors.New("проверка сертификата TLS обязательна")
		}
	}
	port, err := parsePort(u.Port(), 443)
	if err != nil {
		return nil, err
	}
	out := object{"server": u.Hostname(), "server_port": port, "tag": "proxy"}
	user := u.User.Username()
	password, hasPassword := u.User.Password()
	if user == "" {
		return nil, errors.New(invalid)
	}
	sni := q.Get("sni")
	if sni != "" && !validHost(sni) {
		return nil, errors.New("некорректное имя TLS")
	}
	tls := object{"enabled": true, "server_name": sni}
	if alpnRaw := strings.TrimSpace(q.Get("alpn")); alpnRaw != "" && q.Get("security") != "reality" {
		var alpns []string
		for _, item := range strings.Split(alpnRaw, ",") {
			if item = strings.TrimSpace(item); item != "" {
				alpns = append(alpns, item)
			}
		}
		if len(alpns) > 0 {
			tls["alpn"] = alpns
		}
	}
	switch strings.ToLower(u.Scheme) {
	case "vless":
		if hasPassword || !uuidPattern.MatchString(user) || (q.Get("encryption") != "" && q.Get("encryption") != "none") {
			return nil, errors.New("некорректный UUID или шифрование VLESS")
		}
		out["type"], out["uuid"] = "vless", user
		if q.Get("security") != "tls" && q.Get("security") != "reality" {
			return nil, errors.New("VLESS требует TLS или REALITY")
		}
		fp := q.Get("fp")
		if q.Get("security") == "reality" {
			key, err := decode64(q.Get("pbk"))
			sid, sidErr := hex.DecodeString(q.Get("sid"))
			if err != nil || len(key) != 32 || sidErr != nil || len(sid) > 8 || sni == "" {
				return nil, errors.New("некорректные параметры REALITY")
			}
			if fp == "" {
				fp = "chrome"
			}
			tls["reality"] = object{"enabled": true, "public_key": base64.RawURLEncoding.EncodeToString(key), "short_id": q.Get("sid")}
		}
		if fp != "" {
			tls["utls"] = object{"enabled": true, "fingerprint": fp}
		}
		kind := q.Get("type")
		switch kind {
		case "", "tcp":
			if v := q.Get("headerType"); v != "" && v != "none" {
				return nil, errors.New("неподдерживаемый заголовок TCP")
			}
		case "ws":
			tr := object{"type": "ws", "path": q.Get("path")}
			if host := q.Get("host"); host != "" {
				if !validHost(host) {
					return nil, errors.New("некорректный WebSocket Host")
				}
				tr["headers"] = object{"Host": host}
			}
			out["transport"] = tr
		case "grpc":
			if v := q.Get("mode"); v != "" && v != "gun" {
				return nil, errors.New("неподдерживаемый режим gRPC")
			}
			out["transport"] = object{"type": "grpc", "service_name": q.Get("serviceName")}
		default:
			return nil, errors.New("неподдерживаемый транспорт VLESS")
		}
		if flow := q.Get("flow"); flow != "" {
			if flow != "xtls-rprx-vision" || (kind != "" && kind != "tcp") {
				return nil, errors.New("Vision поддерживается только для TCP")
			}
			out["flow"] = flow
		}
	case "hy2", "hysteria2":
		out["type"] = "hysteria2"
		if hasPassword {
			user += ":" + password
		}
		out["password"] = user
		if obfs := q.Get("obfs"); obfs != "" {
			if obfs != "salamander" || q.Get("obfs-password") == "" {
				return nil, errors.New("неподдерживаемые параметры obfs")
			}
			out["obfs"] = object{"type": obfs, "password": q.Get("obfs-password")}
		}
	case "trojan":
		if hasPassword || (q.Get("type") != "" && q.Get("type") != "tcp") || (q.Get("security") != "" && q.Get("security") != "tls") {
			return nil, errors.New("поддерживается Trojan TLS поверх TCP")
		}
		out["type"], out["password"] = "trojan", user
	default:
		return nil, errors.New("неподдерживаемый протокол")
	}
	out["tls"] = tls
	return out, nil
}

func parsePort(raw string, fallback int) (int, error) {
	if raw == "" && fallback != 0 {
		return fallback, nil
	}
	port, err := strconv.Atoi(raw)
	if err != nil || port < 1 || port > 65535 {
		return 0, errors.New("некорректный порт upstream")
	}
	return port, nil
}

func parseSS(raw string) (object, error) {
	invalid := errors.New("некорректная ссылка Shadowsocks")
	raw, _, _ = strings.Cut(raw, "#")
	raw, query, _ := strings.Cut(raw, "?")
	if query != "" {
		return nil, errors.New("плагины Shadowsocks не поддерживаются")
	}
	raw = strings.TrimSuffix(raw, "/")
	at := strings.LastIndexByte(raw, '@')
	if at < 0 {
		b, err := decode64(raw)
		if err != nil {
			return nil, invalid
		}
		raw = string(b)
		at = strings.LastIndexByte(raw, '@')
	}
	if at < 1 {
		return nil, invalid
	}
	auth, err := url.PathUnescape(raw[:at])
	if err != nil {
		return nil, invalid
	}
	if !strings.Contains(auth, ":") {
		b, err := decode64(auth)
		if err != nil {
			return nil, invalid
		}
		auth = string(b)
	}
	method, password, ok := strings.Cut(auth, ":")
	host, p, err := net.SplitHostPort(raw[at+1:])
	if err != nil || !validHost(host) || !ok || password == "" {
		return nil, invalid
	}
	port, err := parsePort(p, 0)
	if err != nil {
		return nil, err
	}
	switch method {
	case "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305":
	case "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305":
		size := 32
		if method == "2022-blake3-aes-128-gcm" {
			size = 16
		}
		for _, key := range strings.Split(password, ":") {
			b, err := decode64(key)
			if err != nil || len(b) != size {
				return nil, invalid
			}
		}
	default:
		return nil, errors.New("неподдерживаемый метод Shadowsocks")
	}
	return object{"type": "shadowsocks", "tag": "proxy", "method": method, "password": password, "server": host, "server_port": port}, nil
}
