package discovery

import (
	"errors"
	"net"
	"net/netip"
)

// DetectLocalClientIP lets the routing table select a source address without
// transmitting a UDP datagram.
func DetectLocalClientIP(routerHost string) (string, error) {
	dest, err := netip.ParseAddr(routerHost)
	if err != nil || !dest.Is4() || (!dest.IsPrivate() && !dest.IsLoopback()) {
		return "", errors.New("для определения клиента нужен локальный IPv4 роутера")
	}
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(dest, 80)))
	if err != nil {
		return "", errors.New("не удалось определить маршрут ПК до роутера")
	}
	defer conn.Close()
	source := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	if !source.Is4() || (!source.IsPrivate() && !source.IsLoopback()) {
		return "", errors.New("маршрут до роутера не выбрал локальный IPv4")
	}
	return source.String(), nil
}
