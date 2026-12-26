package app

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func TestReachabilityOffline(t *testing.T) {
	s := Server{Host: "edge.example", Port: 443, Protocol: "trojan"}
	address := "192.168.10.1"
	calls := 0
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr(address)}, nil
	}
	dial := func(_ context.Context, network, endpoint string) (net.Conn, error) {
		calls++
		if network != "tcp4" || endpoint != "192.0.2.1:443" {
			t.Fatal("connected to unexpected address")
		}
		local, remote := net.Pipe()
		remote.Close()
		return local, nil
	}
	if !strings.Contains(endpointCheck(t.Context(), s, lookup, dial), "локального") || calls != 0 {
		t.Fatal("local endpoint allowed")
	}
	address = "192.0.2.1"
	if !strings.Contains(endpointCheck(t.Context(), s, lookup, dial), "не проверялись") || calls != 1 {
		t.Fatal("incorrect proxy assurance")
	}
	s.Protocol = "wireguard"
	if !strings.Contains(endpointCheck(t.Context(), s, lookup, dial), "UDP") || calls != 1 {
		t.Fatal("dialed UDP endpoint")
	}
}
