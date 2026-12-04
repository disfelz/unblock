package discovery

import (
	"context"
	"net"
	"net/netip"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

type Candidate struct {
	IP      string `json:"ip"`
	SSHOpen bool   `json:"ssh_open"`
}

// LocalGateway returns a route-table suggestion without probing the network.
func LocalGateway(ctx context.Context) string {
	ip := detectDefaultGateway(ctx)
	if !ip.IsValid() {
		return ""
	}
	return ip.String()
}

// DiscoverRouters checks the default gateway followed by on-link fallback addresses.
func DiscoverRouters(ctx context.Context) []Candidate {
	return discoverRouters(ctx, detectDefaultGateway(ctx), onLink, sshOpen)
}

func discoverRouters(ctx context.Context, gateway netip.Addr, local func(netip.Addr) bool, open func(context.Context, netip.Addr) bool) []Candidate {
	candidates := []Candidate{}
	for _, ip := range []netip.Addr{gateway, netip.MustParseAddr("192.168.31.1"), netip.MustParseAddr("192.168.1.1")} {
		if ctx.Err() != nil {
			break
		}
		if !ip.IsValid() || (ip != gateway && !local(ip)) {
			continue
		}
		if len(candidates) > 0 && candidates[0].IP == ip.String() {
			continue
		}
		found := open(ctx, ip)
		candidates = append(candidates, Candidate{IP: ip.String(), SSHOpen: found})
		if found {
			break
		}
	}
	return candidates
}

func onLink(ip netip.Addr) bool {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return false
	}
	for _, addr := range addrs {
		prefix, err := netip.ParsePrefix(addr.String())
		if err == nil && prefix.Bits() > 0 && prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func sshOpen(ctx context.Context, ip netip.Addr) bool {
	dialer := net.Dialer{Timeout: 1200 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), "22"))
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

func Recommended(candidates []Candidate) string {
	for _, c := range candidates {
		if c.SSHOpen {
			return c.IP
		}
	}
	return ""
}

func detectDefaultGateway(ctx context.Context) netip.Addr {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "(Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object -First 1).NextHop")
	case "darwin":
		cmd = exec.CommandContext(ctx, "sh", "-c", "route -n get default | awk '/gateway:/ {print $2}'")
	default:
		cmd = exec.CommandContext(ctx, "sh", "-c", "ip -4 route show default | awk '/^default via/ {print $3; exit}'")
	}
	out, err := cmd.Output()
	if err != nil {
		return netip.Addr{}
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(string(out)))
	if err != nil || !ip.Is4() || !ip.IsPrivate() {
		return netip.Addr{}
	}
	return ip
}
