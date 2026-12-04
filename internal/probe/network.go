package probe

import (
	"encoding/hex"
	"net/netip"
	"regexp"
	"strings"
)

func curlProtocols(raw string) []string {
	raw, ok := strings.CutPrefix(strings.TrimSpace(raw), "Protocols:")
	if !ok {
		return nil
	}
	var values []string
	for _, token := range strings.Fields(strings.ToLower(raw)) {
		switch token {
		case "http", "https", "socks5":
			values = append(values, token)
		}
	}
	return values
}

func dnsListenAddr(sockets, lan, host string) string {
	addr, err := netip.ParseAddr(lan)
	if err != nil {
		addr, _ = netip.ParseAddr(host)
	}
	ports := strings.Fields(strings.ToUpper(sockets))
	for _, port := range ports {
		if port == "0100007F:0035" || port == "00000000:0035" {
			return "127.0.0.1"
		}
	}
	if addr.Is4() {
		b := addr.As4()
		reversed := []byte{b[3], b[2], b[1], b[0]}
		match := strings.ToUpper(hex.EncodeToString(reversed)) + ":0035"
		for _, port := range ports {
			if port == match {
				return addr.String()
			}
		}
	}
	return ""
}

var localRouteLine = regexp.MustCompile(`^[a-zA-Z0-9 .:/_-]{1,160}$`)

func localRouteSample(raw string) []string {
	var sample []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.Join(strings.Fields(line), " ")
		if localRouteLine.MatchString(line) && (strings.HasPrefix(line, "local ") || strings.HasPrefix(line, "broadcast ")) {
			fields := strings.Fields(line)
			for i, field := range fields {
				host, bits, hasPrefix := strings.Cut(field, "/")
				addr, err := netip.ParseAddr(host)
				if err == nil && addr.Is4() && addr.IsGlobalUnicast() && !addr.IsPrivate() {
					fields[i] = "redacted-wan"
					if hasPrefix {
						fields[i] += "/" + bits
					}
				}
			}
			sample = append(sample, strings.Join(fields, " "))
			if len(sample) == 2 {
				break
			}
		}
	}
	return sample
}
