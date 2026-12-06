package singbox

import "github.com/disfelz/unblock/internal/domains"

// NormalizeDomainSuffixes validates the suffixes used in sing-box and dnsmasq.
func NormalizeDomainSuffixes(values []string) ([]string, error) {
	return domains.NormalizeSuffixes(values)
}

type appCIDRGroup struct {
	triggers []string
	cidrs    []string
}

var appCIDRGroups = []appCIDRGroup{
	{
		// Telegram (AS62041 / AS62014 / AS59930 — core.telegram.org/resources/cidr.txt)
		triggers: []string{"telegram.org", "t.me", "telegram.me", "tdesktop.com", "telegram-cdn.org"},
		cidrs: []string{
			"91.108.4.0/22",
			"91.108.8.0/22",
			"91.108.12.0/22",
			"91.108.16.0/22",
			"91.108.20.0/22",
			"91.108.56.0/22",
			"91.105.192.0/23",
			"149.154.160.0/20",
			"185.76.151.0/24",
		},
	},
	{
		// Meta: WhatsApp, Instagram, Facebook, Threads (AS32934)
		triggers: []string{"whatsapp.com", "whatsapp.net", "wa.me", "instagram.com", "facebook.com", "fb.com", "threads.net", "threads.com", "messenger.com", "meta.com"},
		cidrs: []string{
			"31.13.24.0/21",
			"31.13.64.0/18",
			"66.220.144.0/20",
			"69.63.176.0/20",
			"69.171.224.0/19",
			"157.240.0.0/16",
			"173.252.64.0/18",
			"179.60.192.0/22",
			"185.60.216.0/22",
			"199.201.64.0/22",
			"204.15.20.0/22",
		},
	},
	{
		// Roblox UDP game servers (AS22697)
		triggers: []string{"roblox.com", "rbxcdn.com", "rbx.com"},
		cidrs: []string{
			"128.116.0.0/17",
			"209.206.40.0/21",
		},
	},
	{
		// X / Twitter mobile fallback IPs (AS13414)
		triggers: []string{"x.com", "twitter.com", "t.co", "twimg.com"},
		cidrs: []string{
			"104.244.40.0/21",
			"192.133.76.0/22",
			"199.16.156.0/22",
			"199.59.148.0/22",
			"199.96.56.0/21",
		},
	},
}

// ExtraAppCIDRs returns the IPv4 networks triggered by normalized domain suffixes.
func ExtraAppCIDRs(domains []string) []string {
	present := make(map[string]struct{}, len(domains))
	for _, d := range domains {
		present[d] = struct{}{}
	}
	seenCIDR := make(map[string]struct{})
	var out []string
	for _, g := range appCIDRGroups {
		matched := false
		for _, trig := range g.triggers {
			if _, ok := present[trig]; ok {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		for _, cidr := range g.cidrs {
			if _, dup := seenCIDR[cidr]; dup {
				continue
			}
			seenCIDR[cidr] = struct{}{}
			out = append(out, cidr)
		}
	}
	return out
}
