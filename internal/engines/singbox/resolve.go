package singbox

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"time"

	"github.com/disfelz/unblock/internal/engines"
	"golang.org/x/net/dns/dnsmessage"
)

func resolveIPv4(ctx context.Context, req *engines.ConfigRequest, host string,
	system func(context.Context, string, string) ([]netip.Addr, error),
	doh func(context.Context, string, string) ([]netip.Addr, error)) error {
	try := func(lookup func(context.Context) ([]netip.Addr, error)) bool {
		attempt, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		addrs, err := lookup(attempt)
		if err != nil {
			return false
		}
		for _, ip := range addrs {
			if ip.Is4() && ip.IsGlobalUnicast() && !ip.IsPrivate() &&
				!netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
				req.UpstreamIP = ip.String()
				return true
			}
		}
		return false
	}
	if try(func(ctx context.Context) ([]netip.Addr, error) { return system(ctx, "ip4", host) }) {
		return nil
	}
	for _, endpoint := range []string{"https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"} {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if try(func(ctx context.Context) ([]netip.Addr, error) { return doh(ctx, endpoint, host) }) {
			return nil
		}
	}
	return errors.New("DNS не определил публичный IPv4 сервера профиля. Укажите IPv4 в расширенных настройках")
}

var dnsHTTP = &http.Client{
	Transport:     &http.Transport{},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func dohIPv4(ctx context.Context, endpoint, host string) ([]netip.Addr, error) {
	return lookupDoH(ctx, dnsHTTP, endpoint, host)
}

func lookupDoH(ctx context.Context, client *http.Client, endpoint, host string) ([]netip.Addr, error) {
	const invalidResponse = "ответ DoH не содержит ожидаемую запись IPv4"
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return nil, errors.New(invalidResponse)
	}
	question := dnsmessage.Question{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}
	message := dnsmessage.Message{Header: dnsmessage.Header{RecursionDesired: true}, Questions: []dnsmessage.Question{question}}
	packet, err := message.Pack()
	if err != nil {
		return nil, errors.New(invalidResponse)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(packet))
	if err != nil {
		return nil, errors.New("не удалось создать запрос DoH")
	}
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("Content-Type", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("резолвер DoH недоступен")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("резолвер DoH недоступен")
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil || len(raw) > 65535 || message.Unpack(raw) != nil || message.ID != 0 ||
		!message.Response || message.Truncated || message.RCode != dnsmessage.RCodeSuccess ||
		len(message.Questions) != 1 || message.Questions[0] != question {
		return nil, errors.New(invalidResponse)
	}
	var ips []netip.Addr
	for range 16 {
		next := name
		for _, item := range message.Answers {
			if item.Header.Name != name || item.Header.Class != dnsmessage.ClassINET {
				continue
			}
			switch body := item.Body.(type) {
			case *dnsmessage.AResource:
				ips = append(ips, netip.AddrFrom4(body.A))
			case *dnsmessage.CNAMEResource:
				next = body.CNAME
			}
		}
		if len(ips) != 0 || next == name {
			break
		}
		name = next
	}
	return ips, nil
}
