package drivers

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/disfelz/unblock/internal/domains"
	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
)

const ipsetCreate = "create unblock hash:net family inet hashsize 1024 maxelem 65536"

func ipsetFiles(plan *Plan, p *probe.DevicePassport, n Network) error {
	if !p.SupportsIpsetSelective() || n.DnsmasqConfDir != p.DnsmasqConfDir || !probe.ValidDnsmasqConfDir(n.DnsmasqConfDir) {
		return errors.New("не подтверждены возможности ipset или каталог dnsmasq")
	}
	dns, restore, err := RenderIpsetDomainFiles(n.Domains, n.StaticCIDRs)
	if err != nil {
		return err
	}
	plan.Files["dnsmasq-unblock.conf"] = dns
	plan.Files["ipset-static.restore"] = restore
	return nil
}

// RenderIpsetDomainFiles is shared by persistent installation and domain updates.
func RenderIpsetDomainFiles(values, cidrs []string) (string, string, error) {
	suffixes, err := domains.NormalizeSuffixes(values)
	if err != nil {
		return "", "", err
	}
	var dns, restore strings.Builder
	for _, domain := range suffixes {
		fmt.Fprintf(&dns, "server=/%s/127.0.0.1#%d\nipset=/%s/unblock\n", domain, DNSPort, domain)
	}
	restore.WriteString(ipsetCreate + " timeout 86400 -exist\n")
	seen := make(map[netip.Prefix]bool, len(cidrs))
	for _, raw := range cidrs {
		subnet, err := netip.ParsePrefix(raw)
		if err != nil || !subnet.Addr().Is4() || subnet.Bits() == 0 {
			return "", "", errors.New("некорректная статическая IPv4-подсеть для ipset")
		}
		subnet = subnet.Masked()
		if !seen[subnet] {
			fmt.Fprintf(&restore, "add unblock %s timeout 0 -exist\n", subnet)
			seen[subnet] = true
		}
	}
	return dns.String(), restore.String(), nil
}

func ipsetDNSPaths(dir string) string {
	return "DNSMASQ_CONF_DIR=" + transport.ShellQuote(dir) + "\n" + `
DNS_FILE="$DNSMASQ_CONF_DIR/unblock.conf"
DNS_SOURCE="$BASE/dnsmasq-unblock.conf"
`
}

const ipsetUp = `
[ -d "$DNSMASQ_CONF_DIR" ] && [ -x /etc/init.d/dnsmasq ] || exit 78
[ ! -e "$DNS_FILE" ] && [ ! -L "$DNS_FILE" ] || exit 78
dnsmasq --test -C "$DNS_SOURCE" >/dev/null 2>&1 || exit 78
boot_id=$(cat /proc/sys/kernel/random/boot_id) || exit 77
[ -n "$boot_id" ] || exit 77
# Claim the name exclusively before restore can use -exist.
legacy=0
if ! ipset ` + ipsetCreate + ` timeout 86400 2>/dev/null; then
    ipset ` + ipsetCreate + ` || exit 77
    legacy=1
fi
if ! printf '%s\n' "$boot_id" > "$BASE/ipset-owned"; then
    ipset destroy unblock 2>/dev/null || :
    exit 77
fi
if [ "$legacy" = 0 ]; then
    ipset restore < "$BASE/ipset-static.restore" || exit 77
else
    restore=$(sed 's/ timeout [0-9][0-9]*//g' "$BASE/ipset-static.restore") || exit 77
    printf '%s\n' "$restore" | ipset restore || exit 77
fi
`

const ipsetPublishDNS = `
publish_dns_config() {
    tmp_dns=$(mktemp "$DNSMASQ_CONF_DIR/.unblock.XXXXXX") || return 1
    if ! cp "$DNS_SOURCE" "$tmp_dns" || ! chmod 0644 "$tmp_dns" ||
       ! ln "$tmp_dns" "$DNS_FILE"; then
        rm -f "$tmp_dns"
        return 1
    fi
    rm -f "$tmp_dns" || :
}
`

const ipsetInstallDNS = ipsetPublishDNS + `
# Publish a regular 0644 file without replacing an existing entry.
publish_dns_config || exit 78
if ! printf '%s\n' "$boot_id" > "$BASE/dnsmasq-owned"; then
    rm -f "$DNS_FILE"
    exit 78
fi
/etc/init.d/dnsmasq restart >/dev/null 2>&1 || exit 78
`

const ipsetDown = ipsetPublishDNS + `
if [ -f "$BASE/dnsmasq-owned" ]; then
    if [ -e "$DNS_FILE" ] || [ -L "$DNS_FILE" ]; then
        [ ! -L "$DNS_FILE" ] && cmp -s "$DNS_SOURCE" "$DNS_FILE" || exit 78
        rm -f "$DNS_FILE" || exit 78
        if ! /etc/init.d/dnsmasq restart >/dev/null 2>&1; then
            # Keep the owned config on disk so cleanup can retry the restart.
            publish_dns_config || :
            exit 78
        fi
    fi
    rm -f "$BASE/dnsmasq-owned" || exit 78
fi
if [ -f "$BASE/ipset-owned" ]; then
    if ipset list -n unblock >/dev/null 2>&1; then
        boot_id=$(cat /proc/sys/kernel/random/boot_id) || exit 77
        saved_boot=$(cat "$BASE/ipset-owned") || exit 77
        [ -n "$boot_id" ] || exit 77
        if [ "$boot_id" = "$saved_boot" ]; then ipset destroy unblock 2>/dev/null || exit 77; fi
    fi
    rm -f "$BASE/ipset-owned" || exit 77
fi
`
