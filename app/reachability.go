package app

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// A successful TCP handshake is not evidence that proxy authentication worked.
// Resolve once, reject non-public addresses and dial only the exact checked IP.
func (a *App) CheckEndpoint(id string) (string, error) {
	ctx, done, err := a.begin(6 * time.Second)
	if err != nil {
		return "", err
	}
	defer done()
	raw, err := a.profileRaw(id)
	if err != nil {
		return "", err
	}
	s, _, err := metadata(id, savedProfile{Link: raw})
	if err != nil {
		return "", err
	}
	d := &net.Dialer{}
	return endpointCheck(ctx, s, net.DefaultResolver.LookupNetIP, d.DialContext), nil
}

func endpointCheck(ctx context.Context, s Server, lookup func(context.Context, string, string) ([]netip.Addr, error), dial func(context.Context, string, string) (net.Conn, error)) string {
	if s.Protocol == "wireguard" || s.Protocol == "hysteria2" {
		return "Сервер использует UDP. Для проверки нужен тест на роутере."
	}
	ip, err := netip.ParseAddr(s.Host)
	dns := "IPv4 из профиля"
	if err != nil {
		ips, e := lookup(ctx, "ip4", s.Host)
		if e != nil || len(ips) == 0 {
			return "DNS не вернул IPv4. TCP не проверен."
		}
		ip = ips[0].Unmap()
		dns = "DNS вернул IPv4"
	}
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
		return dns + " · TCP не проверен для локального адреса."
	}
	conn, err := dial(ctx, "tcp4", net.JoinHostPort(ip.String(), strconv.Itoa(s.Port)))
	if err != nil {
		return dns + " · TCP недоступен с этого компьютера."
	}
	conn.Close()
	return dns + " · TCP доступен с этого компьютера. Вход и HTTPS через прокси не проверялись."
}
