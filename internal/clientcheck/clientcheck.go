package clientcheck

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// Measurement keeps the full egress address in memory only.
type Measurement struct {
	DNSOK      bool   `json:"dns_ok"`
	HTTPSOK    bool   `json:"https_ok"`
	MaskedIPv4 string `json:"masked_ipv4,omitempty"`
	ip         netip.Addr
}
type Result struct {
	Before        Measurement `json:"before"`
	During        Measurement `json:"during"`
	EgressChanged *bool       `json:"egress_changed"`
}

type Checker struct {
	http      *http.Client
	endpoints []string
	resolver  func(context.Context, string, string) ([]netip.Addr, error)
}

func New() *Checker {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp4", addr)
		},
		DisableKeepAlives: true, TLSHandshakeTimeout: 3 * time.Second,
	}
	return &Checker{
		http:      &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		endpoints: []string{"https://api.ipify.org", "https://ifconfig.me/ip"},
		resolver:  net.DefaultResolver.LookupNetIP,
	}
}

func (c *Checker) CheckBeforePilot(ctx context.Context) Measurement { return c.measure(ctx) }
func (c *Checker) CheckDuringPilot(ctx context.Context, before Measurement) Result {
	during := c.measure(ctx)
	result := Result{Before: before, During: during}
	if before.ip.IsValid() && during.ip.IsValid() {
		changed := before.ip != during.ip
		result.EgressChanged = &changed
	}
	return result
}
func (c *Checker) measure(parent context.Context) Measurement {
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	dns := make(chan bool, 1)
	go func() {
		addrs, err := c.resolver(ctx, "ip4", "example.com")
		dns <- err == nil && len(addrs) > 0
	}()
	m := c.https(ctx)
	select {
	case m.DNSOK = <-dns:
	case <-ctx.Done():
	}
	return m
}
func (c *Checker) https(ctx context.Context) Measurement {
	var m Measurement
	for i, url := range c.endpoints {
		attempt := ctx
		cancel := func() {}
		if i+1 < len(c.endpoints) {
			attempt, cancel = context.WithTimeout(ctx, 2400*time.Millisecond)
		}
		ok, ip := c.request(attempt, url)
		cancel()
		m.HTTPSOK = m.HTTPSOK || ok
		if ip.Is4() {
			m.ip = ip
			m.MaskedIPv4 = netip.PrefixFrom(ip, 24).Masked().String()
			return m
		}
	}
	return m
}
func (c *Checker) request(ctx context.Context, url string) (bool, netip.Addr) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false, netip.Addr{}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return false, netip.Addr{}
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, netip.Addr{}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 65))
	if err != nil || len(raw) > 64 {
		return true, netip.Addr{}
	}
	ip, _ := netip.ParseAddr(strings.TrimSpace(string(raw)))
	return true, ip
}
