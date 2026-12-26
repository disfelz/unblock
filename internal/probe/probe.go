package probe

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/disfelz/unblock/internal/transport"
)

type OSType string

const (
	OSMiWiFiStock     OSType = "miwifi_stock"
	OSOpenWrt         OSType = "openwrt"
	OSKeeneticEntware OSType = "keenetic_entware"
	OSAsuswrt         OSType = "asuswrt"
	OSGenericLinux    OSType = "generic_linux"
	OSUnknown         OSType = "unknown"
)

type FirewallType string

const (
	FirewallNftables FirewallType = "nftables"
	FirewallIptables FirewallType = "iptables"
	FirewallUnknown  FirewallType = "unknown"
)

const TunInterface = "unblock0"

// These patterns describe the selectors the pilot and permanent modes write.
// Supports both TPROXY (local ... dev lo) and Policy-Routed TUN (default dev unblock0).
const PilotRuleSelector = `^11089:[[:space:]]+(from[[:space:]]+all[[:space:]]+)?fwmark[[:space:]]+0x0*1000000/0x0*1000000[[:space:]]+(lookup|table)[[:space:]]+100([[:space:]]|$)`
const PilotRouteSelector = `^(local[[:space:]]+(default|0\.0\.0\.0/0)[[:space:]]+dev[[:space:]]+lo|(default|0\.0\.0\.0/0)[[:space:]]+dev[[:space:]]+unblock0)[[:space:]]+table[[:space:]]+100([[:space:]]|$)`
const PilotRuleCollision = `^11089:|(^|[[:space:]])(lookup|table)[[:space:]]+100([[:space:]]|$)`
const PilotRouteCollision = `(^|[[:space:]])table[[:space:]]+100([[:space:]]|$)`

type PilotLockHolder struct {
	PID        int    `json:"pid"`
	Role       string `json:"role"`
	StartTicks uint64 `json:"start_ticks,omitempty"`
}

type PilotNetworkEvidence struct {
	Rule     string `json:"rule"`
	Route    string `json:"route"`
	Firewall string `json:"firewall"`
}

// DevicePassport is a read-only hardware and firmware fingerprint of a router.
type DevicePassport struct {
	Host                 string               `json:"host"`
	OSType               OSType               `json:"os_type"`
	Model                string               `json:"model"`
	FirmwareVersion      string               `json:"firmware_version"`
	KernelVersion        string               `json:"kernel_version"`
	KernelArch           string               `json:"kernel_arch"`
	UserspaceArch        string               `json:"userspace_arch"`
	IsRoot               bool                 `json:"is_root"`
	LANInterface         string               `json:"lan_interface"`
	Firewall             FirewallType         `json:"firewall"`
	PersistentDir        string               `json:"persistent_dir"`
	PersistentFreeMB     int                  `json:"persistent_free_mb"`
	TmpFreeMB            int                  `json:"tmp_free_mb"`
	ExistingPersistentMB int                  `json:"existing_persistent_mb,omitempty"`
	ExistingTmpMB        int                  `json:"existing_tmp_mb,omitempty"`
	AvailableRAMMB       *int                 `json:"available_ram_mb,omitempty"`
	TotalRAMMB           int                  `json:"total_ram_mb"`
	HasTun               bool                 `json:"has_tun"`
	HasTProxy            bool                 `json:"has_tproxy"`
	HasNFQueue           bool                 `json:"has_nfqueue"`
	HasGzip              bool                 `json:"has_gzip"`
	HasSHA256            bool                 `json:"has_sha256"`
	HasFlock             bool                 `json:"has_flock"`
	HasSetsid            bool                 `json:"has_setsid"`
	HasNohup             bool                 `json:"has_nohup"`
	HasIP                bool                 `json:"has_ip"`
	HasUCI               bool                 `json:"has_uci"`
	HasProcd             bool                 `json:"has_procd"`
	HasEntware           bool                 `json:"has_entware"`
	HasSystemd           bool                 `json:"has_systemd"`
	HasCurl              bool                 `json:"has_curl"`
	HasIpset             bool                 `json:"has_ipset,omitempty"`
	HasXtSet             bool                 `json:"has_xt_set,omitempty"`
	HasDnsmasqIpset      bool                 `json:"has_dnsmasq_ipset,omitempty"`
	DnsmasqConfDir       string               `json:"dnsmasq_conf_dir,omitempty"`
	CurlProtocols        []string             `json:"curl_protocols,omitempty"`
	DNSListenAddr        string               `json:"dns_listen_addr,omitempty"`
	IPRouteLocalSample   []string             `json:"ip_route_local_sample,omitempty"`
	OffloadModules       []string             `json:"offload_modules,omitempty"`
	PermanentInstalled   bool                 `json:"permanent_installed"`
	PreparationAvailable bool                 `json:"preparation_available"`
	PilotLockHolders     []PilotLockHolder    `json:"pilot_lock_holders"`
	PilotNetworkEvidence PilotNetworkEvidence `json:"pilot_network_evidence"`
	PilotNetworkState    string               `json:"pilot_network_state"`
	PilotStatePresent    bool                 `json:"pilot_state_present"`
	PilotBlockers        []string             `json:"pilot_blockers,omitempty"`
	Warnings             []string             `json:"warnings,omitempty"`
}

// PreferPolicyTUN returns true when policy-routed TUN (MARK + ip rule + TUN device
// + NAT DNS redirect) should be used instead of TPROXY.
// Proven required on MiWiFi stock (Linux 4.4 + Qualcomm ECM/SFE) and any router
// with active hardware offloading or lacking TPROXY.
func (p *DevicePassport) PreferPolicyTUN() bool {
	if p == nil || !p.HasTun {
		return false
	}
	if !p.HasTProxy {
		return true
	}
	return p.OSType == OSMiWiFiStock || len(p.OffloadModules) > 0
}

// UseScopedPolicyTUN is true when policy-routed TUN has both ip and iptables/nftables available.
func (p *DevicePassport) UseScopedPolicyTUN() bool {
	return p.PreferPolicyTUN() && p.HasIP && (p.Firewall == FirewallIptables || p.Firewall == FirewallNftables)
}

func (p *DevicePassport) SupportsIpsetSelective() bool {
	return p.UseScopedPolicyTUN() && p.Firewall == FirewallIptables && p.HasIpset && p.HasXtSet &&
		p.HasDnsmasqIpset && p.DnsmasqConfDir != ""
}

var validIfaceName = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,32}$`)

// Inspect gathers read-only telemetry from any connected Linux router.
func Inspect(ctx context.Context, client interface {
	Run(context.Context, string, io.Reader) (*transport.ExecResult, error)
}, host string) (*DevicePassport, error) {
	script := `
PATH=/usr/sbin:/sbin:/usr/bin:/bin
export PATH
echo "===UID==="; id -u 2>/dev/null || echo 0
echo "===UNAME_M==="; uname -m 2>/dev/null
echo "===UNAME_R==="; uname -r 2>/dev/null
echo "===OS_RELEASE==="; cat /etc/os-release 2>/dev/null || cat /etc/openwrt_release 2>/dev/null
echo "===XIAOMI_VER==="; cat /usr/share/xiaoqiang/xiaoqiang_version 2>/dev/null
echo "===NVRAM_MODEL==="; nvram get model 2>/dev/null || nvram get productid 2>/dev/null
echo "===BOARD_NAME==="; cat /tmp/sysinfo/board_name 2>/dev/null || hostname 2>/dev/null
echo "===ENTWARE==="; [ -f /opt/etc/entware_release ] && cat /opt/etc/entware_release 2>/dev/null || ([ -d /opt/etc/init.d ] && echo "entware")
echo "===ASUSWRT==="; ([ -d /jffs/scripts ] && echo "jffs") || ([ -d /etc/storage ] && command -v nvram >/dev/null 2>&1 && echo "padavan")
echo "===MEMAVAILABLE==="; awk '/^MemAvailable:/ {print $2}' /proc/meminfo 2>/dev/null
echo "===MEMTOTAL==="; awk '/MemTotal/ {print $2}' /proc/meminfo 2>/dev/null
echo "===DF_DATA==="; df -k /data 2>/dev/null | tail -n 1
echo "===DF_OVERLAY==="; df -k /overlay 2>/dev/null | tail -n 1
echo "===DF_OPT==="; df -k /opt 2>/dev/null | tail -n 1
echo "===DF_JFFS==="; df -k /jffs 2>/dev/null | tail -n 1
echo "===DF_ETC==="; df -k /etc 2>/dev/null | tail -n 1
echo "===DF_TMP==="; df -k /tmp 2>/dev/null | tail -n 1
echo "===HAS_NFT==="; command -v nft >/dev/null 2>&1 && echo 1 || echo 0
echo "===HAS_IPT==="; command -v iptables >/dev/null 2>&1 && echo 1 || echo 0
echo "===HAS_IPSET==="; command -v ipset >/dev/null 2>&1 && echo 1 || echo 0
echo "===HAS_XT_SET==="
if grep -qx set /proc/net/ip_tables_matches 2>/dev/null || grep -q '^xt_set ' /proc/modules 2>/dev/null; then echo 1; fi
echo "===HAS_DNSMASQ_IPSET==="
LC_ALL=C dnsmasq -v 2>&1 | awk '/^Compile time options:/ { for(i=1;i<=NF;i++) { if($i=="ipset") yes=1; if($i=="no-ipset") no=1 } } END { if(yes&&!no) print 1 }'
echo "===DNSMASQ_CONF_DIR==="
` + dnsmasqDirectoryProbe + `
echo "===HAS_UCI==="; command -v uci >/dev/null 2>&1 && echo 1 || echo 0
echo "===HAS_PROCD==="; [ -f /etc/rc.common ] && echo 1 || echo 0
echo "===HAS_ENTWARE==="; [ -d /opt/etc/init.d ] && echo 1 || echo 0
echo "===HAS_SYSTEMD==="; command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ] && echo 1 || echo 0
echo "===HAS_GZIP==="; (command -v gzip || command -v gunzip) >/dev/null 2>&1 && echo 1 || echo 0
echo "===HAS_SHA256==="; command -v sha256sum >/dev/null 2>&1 && echo 1 || echo 0
echo "===HAS_NOHUP==="; command -v nohup >/dev/null 2>&1 && echo 1 || echo 0
echo "===HAS_FLOCK==="; command -v flock >/dev/null 2>&1 && echo 1 || echo 0
echo "===HAS_SETSID==="; command -v setsid >/dev/null 2>&1 && echo 1 || echo 0
echo "===PERMANENT_INSTALLED==="
for pdir in /data/unblock /etc/unblock /opt/etc/unblock /jffs/unblock /etc/storage/unblock /opt/unblock; do
    if [ -f "$pdir/permanent.json" ]; then echo 1; break; fi
done
echo "===OFFLOAD==="
lsmod 2>/dev/null | awk '{print $1}' | grep -Ei '^(shortcut_fe|fast_classifier|ecm|qca_nss_ecm|mtk_ppe|nf_flow_table_offload|xt_FLOWOFFLOAD|hwnat)' 2>/dev/null || :
if command -v uci >/dev/null 2>&1; then
    [ "$(uci -q get firewall.@defaults[0].flow_offloading 2>/dev/null || :)" = "1" ] && echo "uci_flow_offloading"
    [ "$(uci -q get firewall.@defaults[0].flow_offloading_hw 2>/dev/null || :)" = "1" ] && echo "uci_flow_offloading_hw"
fi
pilotdir=/etc/unblock
if [ -f /usr/share/xiaoqiang/xiaoqiang_version ]; then
    pilotdir=/data/unblock
elif [ -d /opt/etc/init.d ]; then
    pilotdir=/opt/etc/unblock
elif [ -d /jffs/scripts ]; then
    pilotdir=/jffs/unblock
fi
echo "===EXISTING_PERSISTENT==="
permanent_gzip=
for pdir in /data/unblock /etc/unblock /opt/etc/unblock /jffs/unblock /etc/storage/unblock /opt/unblock; do
    [ -d "$pdir" ] && [ ! -L "$pdir" ] && [ -f "$pdir/permanent.json" ] || continue
    du -sk "$pdir" 2>/dev/null
    if [ -f "$pdir/sing-box.gz" ]; then permanent_gzip=1; fi
done
echo "===EXISTING_TMP==="
if [ "$permanent_gzip" = 1 ] && [ -d /tmp/unblock-bin ] && [ ! -L /tmp/unblock-bin ] && [ -f /tmp/unblock-bin/sing-box ]; then
    du -sk /tmp/unblock-bin 2>/dev/null
fi
echo "===PILOT_STATE==="
for state in /tmp/unblock-lease-v1 /tmp/unblock-pilot /tmp/unblock-bin /tmp/unblock-pilot.log; do
    if [ -e "$state" ] || [ -L "$state" ]; then echo 1; break; fi
done
if [ -e "$pilotdir/owner.json" ] && [ ! -f "$pilotdir/permanent.json" ]; then echo 1; fi
echo "===PILOT_LOCK_HOLDERS==="
if [ -f /tmp/unblock-lease-v1/lock ]; then
    for proc in /proc/[0-9]*; do
        [ -d "$proc/fd" ] || continue
        handles=$(LC_ALL=C ls -l "$proc/fd" 2>/dev/null) || continue
        if ! printf '%s\n' "$handles" | grep -Eq ' -> /tmp/unblock-lease-v1/lock( \(deleted\))?$'; then
            continue
        fi
        role=unknown
        exe=$(readlink "$proc/exe" 2>/dev/null || :)
        case "$exe" in
            "$pilotdir/sing-box"|/tmp/unblock-pilot/sing-box|/tmp/unblock-bin/sing-box) role=sing_box ;;
            /bin/busybox|/bin/sh|/bin/ash)
                log_in=$(readlink "$proc/fd/0" 2>/dev/null || :)
                log_out=$(readlink "$proc/fd/1" 2>/dev/null || :)
                case "$log_in" in
                    "$pilotdir/log-input"|/tmp/unblock-pilot/log-input)
                        if [ "$log_out" = /tmp/unblock-pilot.log ]; then role=log_reader; fi
                        ;;
                esac
                ;;
        esac
        stat=$(cat "$proc/stat" 2>/dev/null || :)
        fields=${stat##*) }
        ticks=$(printf '%s\n' "$fields" | awk '{print $20}')
        case "$ticks" in ''|*[!0-9]*) ticks=0 ;; esac
        printf '%s %s %s\n' "${proc##*/}" "$role" "$ticks"
    done
fi
evidence() {
    data=$1
    selector=$2
    collision=$3
    if printf '%s\n' "$data" | grep -Eq "$collision"; then
        if printf '%s\n' "$data" | grep -E "$collision" | grep -Ev "$selector" >/dev/null; then
            echo other
        else
            echo matches_pilot
        fi
    else
        echo clear
    fi
}
echo "===PILOT_NETWORK_EVIDENCE==="
if rules=$(ip -4 rule show 2>/dev/null); then
    printf 'rule %s\n' "$(evidence "$rules" '` + PilotRuleSelector + `' '` + PilotRuleCollision + `')"
else
    echo 'rule unknown'
fi
if routes=$(ip -4 route show table all 2>/dev/null); then
    printf 'route %s\n' "$(evidence "$routes" '` + PilotRouteSelector + `' '` + PilotRouteCollision + `')"
else
    echo 'route unknown'
fi
if [ "$pilotdir" = /etc/unblock ] && command -v nft >/dev/null 2>&1; then
    if fw=$(nft list tables 2>/dev/null); then
        if printf '%s\n' "$fw" | grep -Fx 'table inet unblock' >/dev/null; then echo 'firewall present'; else echo 'firewall clear'; fi
    else
        echo 'firewall unknown'
    fi
elif command -v iptables-save >/dev/null 2>&1; then
    if fw=$(iptables-save 2>/dev/null); then
        if printf '%s\n' "$fw" | awk '/^\*/ {mangle=($0=="*mangle")} /^:UNBLOCK[[:space:]]/ && mangle {found=1} END {exit !found}'; then echo 'firewall present'; else echo 'firewall clear'; fi
    else
        echo 'firewall unknown'
    fi
else
    echo 'firewall unknown'
fi
echo "===HAS_IP==="; command -v ip >/dev/null 2>&1 && echo 1 || echo 0
echo "===HAS_CURL==="; command -v curl >/dev/null 2>&1 && echo 1 || echo 0
echo "===CURL_PROTOCOLS==="; curl --version 2>/dev/null | awk '/^Protocols:/ {print; exit}'
echo "===IP_ADDRS==="; ip -4 -o addr show 2>/dev/null | awk '{split($4,a,"/"); print $2, a[1]}'
echo "===LAN_IPV4==="; ip -4 addr show dev br-lan 2>/dev/null | awk '$1=="inet" {split($2,a,"/");print a[1];exit}'
echo "===DNS_SOCKETS==="
awk 'FNR>1 && $2 ~ /:0035$/ && ((FILENAME ~ /tcp$/ && $4=="0A") || (FILENAME ~ /udp$/ && $4=="07")) {print $2}' /proc/net/tcp /proc/net/udp 2>/dev/null
echo "===IP_ROUTE_LOCAL_SAMPLE==="; ip -4 route show table local 2>/dev/null | head -n 2
echo "===HAS_TUN==="; [ -c /dev/net/tun ] && echo 1 || (lsmod 2>/dev/null | grep -q '^tun ' && echo 1 || echo 0)
echo "===HAS_TPROXY==="; lsmod 2>/dev/null | grep -qi 'tproxy' && echo 1 || (grep -qi 'tproxy' /proc/net/ip_tables_targets 2>/dev/null && echo 1 || echo 0)
echo "===HAS_NFQUEUE==="; lsmod 2>/dev/null | grep -qi 'nfqueue' && echo 1 || (grep -qi 'nfqueue' /proc/net/ip_tables_targets 2>/dev/null && echo 1 || echo 0)
echo "===ELF_HEADERS==="
for binary in "/proc/$$/exe" /bin/sh /bin/busybox /usr/bin/busybox; do
    [ -r "$binary" ] || continue
    if command -v base64 >/dev/null 2>&1; then
        data=$(dd if="$binary" bs=1 count=20 2>/dev/null | base64 2>/dev/null)
        [ -z "$data" ] || printf 'b64 %s\n' "$data"
    elif command -v openssl >/dev/null 2>&1; then
        data=$(dd if="$binary" bs=1 count=20 2>/dev/null | openssl base64 -A 2>/dev/null)
        [ -z "$data" ] || printf 'b64 %s\n' "$data"
    fi
    if command -v hexdump >/dev/null 2>&1; then
        data=$(hexdump -v -n 20 -e '20/1 "%02x"' "$binary" 2>/dev/null)
        [ -z "$data" ] || printf 'hex %s\n' "$data"
    fi
    data=$(dd if="$binary" bs=1 count=20 2>/dev/null | od -A n -t x1 -v 2>/dev/null | tr -d '[:space:]')
    [ -z "$data" ] || printf 'hex %s\n' "$data"
    data=$(dd if="$binary" bs=1 count=20 2>/dev/null | od -b 2>/dev/null | awk '{for(i=2;i<=NF;i++) printf "%s ",$i}')
    [ -z "$data" ] || printf 'oct %s\n' "$data"
done
echo "===END==="
`
	res, err := client.Run(ctx, "sh -s", strings.NewReader(script))
	if err != nil {
		return nil, fmt.Errorf("probe script failed: %w", err)
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("probe exited with status %d", res.ExitCode)
	}
	return Parse(host, res.Stdout)
}

func Parse(host, output string) (*DevicePassport, error) {
	sections := parseSections(output)
	if _, ok := sections["END"]; !ok || sections["UNAME_M"] == "" || sections["UNAME_R"] == "" {
		return nil, fmt.Errorf("incomplete router passport")
	}

	uidStr := strings.TrimSpace(sections["UID"])
	isRoot := uidStr == "" || uidStr == "0"

	p := &DevicePassport{
		Host:               host,
		KernelArch:         strings.TrimSpace(sections["UNAME_M"]),
		KernelVersion:      strings.TrimSpace(sections["UNAME_R"]),
		IsRoot:             isRoot,
		HasUCI:             strings.TrimSpace(sections["HAS_UCI"]) == "1",
		HasProcd:           strings.TrimSpace(sections["HAS_PROCD"]) == "1",
		HasEntware:         strings.TrimSpace(sections["HAS_ENTWARE"]) == "1",
		HasSystemd:         strings.TrimSpace(sections["HAS_SYSTEMD"]) == "1",
		HasGzip:            sections["HAS_GZIP"] == "1",
		HasSHA256:          sections["HAS_SHA256"] == "1",
		HasNohup:           sections["HAS_NOHUP"] == "1",
		HasSetsid:          sections["HAS_SETSID"] == "1",
		HasFlock:           sections["HAS_FLOCK"] == "1",
		PermanentInstalled: strings.Contains(sections["PERMANENT_INSTALLED"], "1"),
		PilotStatePresent:  strings.Contains(sections["PILOT_STATE"], "1"),
		PilotNetworkState:  "unknown",
		HasIP:              sections["HAS_IP"] == "1",
		HasCurl:            strings.TrimSpace(sections["HAS_CURL"]) == "1",
		HasIpset:           sections["HAS_IPSET"] == "1",
		HasXtSet:           sections["HAS_XT_SET"] == "1",
		HasDnsmasqIpset:    sections["HAS_DNSMASQ_IPSET"] == "1",
		DnsmasqConfDir:     dnsmasqConfDir(sections["DNSMASQ_CONF_DIR"]),
		HasTun:             strings.TrimSpace(sections["HAS_TUN"]) == "1",
		HasTProxy:          strings.TrimSpace(sections["HAS_TPROXY"]) == "1",
		HasNFQueue:         strings.TrimSpace(sections["HAS_NFQUEUE"]) == "1",
	}

	p.OffloadModules = parseOffload(sections["OFFLOAD"])
	p.PilotNetworkEvidence = parsePilotEvidence(sections["PILOT_NETWORK_EVIDENCE"])
	ev := p.PilotNetworkEvidence
	switch {
	case ev.Rule == "clear" && ev.Route == "clear" && ev.Firewall == "clear":
		p.PilotNetworkState = "clear"
	case ev.Rule == "matches_pilot" || ev.Rule == "other" || ev.Route == "matches_pilot" || ev.Route == "other" || ev.Firewall == "present":
		p.PilotNetworkState = "present"
	}

	p.PilotLockHolders = parsePilotLockHolders(sections["PILOT_LOCK_HOLDERS"])
	p.CurlProtocols = curlProtocols(sections["CURL_PROTOCOLS"])
	p.DNSListenAddr = dnsListenAddr(sections["DNS_SOCKETS"], sections["LAN_IPV4"], host)
	p.IPRouteLocalSample = localRouteSample(sections["IP_ROUTE_LOCAL_SAMPLE"])
	p.UserspaceArch = detectUserspace(p.KernelArch, sections["ELF_HEADERS"])
	p.LANInterface = detectLANInterface(host, sections["IP_ADDRS"])

	xqVer := sections["XIAOMI_VER"]
	osRel := sections["OS_RELEASE"]
	nvramModel := strings.TrimSpace(sections["NVRAM_MODEL"])
	boardName := strings.TrimSpace(sections["BOARD_NAME"])
	entware := strings.TrimSpace(sections["ENTWARE"])
	asuswrt := strings.TrimSpace(sections["ASUSWRT"])

	osID := strings.ToLower(extractKey(osRel, "ID="))
	if osID == "" {
		osID = strings.ToLower(extractKey(osRel, "DISTRIB_ID="))
	}

	switch {
	case extractKey(xqVer, "option HARDWARE") != "" || extractKey(xqVer, "option ROM") != "":
		p.OSType = OSMiWiFiStock
		p.Model = extractKey(xqVer, "option HARDWARE")
		if p.Model == "" {
			p.Model = nvramModel
		}
		p.FirmwareVersion = extractKey(xqVer, "option ROM")
		p.PersistentDir = "/data/unblock"
		p.PersistentFreeMB = parseDFFreeMB(sections["DF_DATA"])
	case osID == "openwrt" || osID == "immortalwrt" || osID == "lede":
		p.OSType = OSOpenWrt
		p.Model = boardName
		p.FirmwareVersion = extractKey(osRel, "VERSION_ID=")
		if p.FirmwareVersion == "" {
			p.FirmwareVersion = extractKey(osRel, "DISTRIB_RELEASE=")
		}
		p.PersistentDir = "/etc/unblock"
		p.PersistentFreeMB = parseDFFreeMB(sections["DF_OVERLAY"])
		if p.PersistentFreeMB == 0 {
			p.PersistentFreeMB = parseDFFreeMB(sections["DF_ETC"])
		}
	case entware != "":
		p.OSType = OSKeeneticEntware
		p.Model = boardName
		if p.Model == "" {
			p.Model = "Keenetic"
		}
		p.FirmwareVersion = firstLine(entware)
		p.PersistentDir = "/opt/etc/unblock"
		p.PersistentFreeMB = parseDFFreeMB(sections["DF_OPT"])
		if p.LANInterface == "br-lan" && sections["IP_ADDRS"] == "" {
			p.LANInterface = "br0"
		}
	case asuswrt != "":
		p.OSType = OSAsuswrt
		p.Model = nvramModel
		if p.Model == "" {
			p.Model = boardName
		}
		p.FirmwareVersion = asuswrt
		if asuswrt == "jffs" {
			p.PersistentDir = "/jffs/unblock"
			p.PersistentFreeMB = parseDFFreeMB(sections["DF_JFFS"])
		} else {
			p.PersistentDir = "/etc/storage/unblock"
			p.PersistentFreeMB = parseDFFreeMB(sections["DF_ETC"])
		}
		if p.LANInterface == "br-lan" && sections["IP_ADDRS"] == "" {
			p.LANInterface = "br0"
		}
	case p.KernelArch != "" && (p.HasIP || p.HasTun || p.HasTProxy):
		p.OSType = OSGenericLinux
		p.Model = boardName
		if p.Model == "" {
			p.Model = extractKey(osRel, "PRETTY_NAME=")
		}
		if p.Model == "" {
			p.Model = "Linux Router"
		}
		p.FirmwareVersion = extractKey(osRel, "VERSION_ID=")
		p.PersistentDir = "/opt/unblock"
		p.PersistentFreeMB = parseDFFreeMB(sections["DF_OPT"])
		if p.PersistentFreeMB == 0 {
			p.PersistentFreeMB = parseDFFreeMB(sections["DF_ETC"])
		}
	default:
		p.OSType = OSUnknown
		p.Model = boardName
		p.PersistentDir = "/tmp/unblock"
	}

	p.TmpFreeMB = parseDFFreeMB(sections["DF_TMP"])
	if p.PermanentInstalled {
		p.ExistingPersistentMB = parseDirectoryMB(sections["EXISTING_PERSISTENT"], p.PersistentDir)
		p.ExistingTmpMB = parseDirectoryMB(sections["EXISTING_TMP"], "/tmp/unblock-bin")
	}
	if kb, err := strconv.Atoi(strings.TrimSpace(sections["MEMAVAILABLE"])); err == nil && kb >= 0 {
		mb := kb / 1024
		p.AvailableRAMMB = &mb
	}
	if kb, err := strconv.Atoi(strings.TrimSpace(sections["MEMTOTAL"])); err == nil {
		p.TotalRAMMB = kb / 1024
	}

	hasNFT := strings.TrimSpace(sections["HAS_NFT"]) == "1"
	hasIPT := strings.TrimSpace(sections["HAS_IPT"]) == "1"
	if p.OSType == OSOpenWrt && hasNFT {
		p.Firewall = FirewallNftables
	} else if hasIPT {
		p.Firewall = FirewallIptables
	} else if hasNFT {
		p.Firewall = FirewallNftables
	} else {
		p.Firewall = FirewallUnknown
	}

	if !p.IsRoot {
		p.Warnings = append(p.Warnings, "SSH-сессия не имеет прав root (требуется uid=0)")
	}
	if p.UserspaceArch == "unknown" {
		p.Warnings = append(p.Warnings, "Архитектура userspace не подтверждена ELF")
	}
	if p.PersistentFreeMB+p.ExistingPersistentMB < 15 {
		p.Warnings = append(p.Warnings,
			fmt.Sprintf("Мало места в постоянном разделе %s (%d МиБ): может использоваться сжатый образ sing-box.gz или временное хранилище", p.PersistentDir, p.PersistentFreeMB))
	}
	if !p.HasTProxy && !p.HasTun {
		p.Warnings = append(p.Warnings, "Не обнаружены модули TPROXY и TUN — прозрачная маршрутизация недоступна")
	}
	if len(p.OffloadModules) > 0 && !p.HasTun {
		p.Warnings = append(p.Warnings,
			fmt.Sprintf("Обнаружено ускорение трафика (%s): клиентские потоки могут обходить mangle PREROUTING", strings.Join(p.OffloadModules, ", ")))
	}

	return p, nil
}

func detectLANInterface(host, raw string) string {
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[1] == host && validIfaceName.MatchString(fields[0]) && fields[0] != "lo" {
			return fields[0]
		}
	}
	for _, preferred := range []string{"br-lan", "br0", "lan0"} {
		for _, line := range strings.Split(raw, "\n") {
			fields := strings.Fields(line)
			if len(fields) >= 1 && fields[0] == preferred {
				return preferred
			}
		}
	}
	return "br-lan"
}

func parseOffload(raw string) []string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		name := strings.TrimSpace(line)
		if name == "" || seen[name] || !validIfaceName.MatchString(name) {
			continue
		}
		seen[name] = true
		out = append(out, name)
		if len(out) == 8 {
			break
		}
	}
	return out
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(line)
}

func parsePilotLockHolders(data string) []PilotLockHolder {
	out := []PilotLockHolder{}
	for _, line := range strings.Split(data, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || len(fields) > 3 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 1 {
			continue
		}
		role := fields[1]
		if role != "log_reader" && role != "sing_box" && role != "unknown" {
			continue
		}
		var start uint64
		if len(fields) == 3 {
			var err error
			start, err = strconv.ParseUint(fields[2], 10, 64)
			if err != nil {
				continue
			}
		}
		out = append(out, PilotLockHolder{PID: pid, Role: role, StartTicks: start})
		if len(out) == 16 {
			break
		}
	}
	return out
}

func parsePilotEvidence(raw string) PilotNetworkEvidence {
	ev := PilotNetworkEvidence{Rule: "unknown", Route: "unknown", Firewall: "unknown"}
	for _, line := range strings.Split(raw, "\n") {
		key, value, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		switch key {
		case "rule", "route":
			if value != "clear" && value != "matches_pilot" && value != "other" {
				continue
			}
			if key == "rule" {
				ev.Rule = value
			} else {
				ev.Route = value
			}
		case "firewall":
			if value == "clear" || value == "present" {
				ev.Firewall = value
			}
		}
	}
	return ev
}

func parseSections(out string) map[string]string {
	result := make(map[string]string)
	var current string
	var buf strings.Builder

	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "===") && strings.HasSuffix(trimmed, "===") {
			if current != "" {
				result[current] = strings.TrimSpace(buf.String())
			}
			current = strings.Trim(trimmed, "=")
			buf.Reset()
			continue
		}
		if current != "" {
			buf.WriteString(line)
			buf.WriteByte('\n')
		}
	}
	if current != "" {
		result[current] = strings.TrimSpace(buf.String())
	}
	return result
}

func detectUserspace(kernel, headers string) string {
	detected := ""
	for _, line := range strings.Split(headers, "\n") {
		kind, value, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		var head []byte
		var err error
		switch kind {
		case "b64":
			head, err = base64.StdEncoding.Strict().DecodeString(value)
		case "hex":
			head, err = hex.DecodeString(value)
		case "oct":
			for _, token := range strings.Fields(value) {
				n, parseErr := strconv.ParseUint(token, 8, 8)
				if parseErr != nil || len(token) != 3 {
					head = nil
					break
				}
				head = append(head, byte(n))
			}
		default:
			continue
		}
		if err != nil || len(head) != 20 || string(head[:4]) != "\x7fELF" || head[6] != 1 {
			continue
		}
		arch := elfArch(kernel, head)
		if arch == "" || (detected != "" && detected != arch) {
			return "unknown"
		}
		detected = arch
	}
	if detected == "" {
		return "unknown"
	}
	return detected
}

func elfArch(kernel string, head []byte) string {
	class, order := head[4], head[5]
	machine := uint16(head[18]) | uint16(head[19])<<8
	if order == 2 {
		machine = uint16(head[19]) | uint16(head[18])<<8
	}
	switch {
	case class == 2 && order == 1 && machine == 183 && (kernel == "aarch64" || kernel == "arm64"):
		return "linux/arm64"
	case class == 1 && order == 1 && machine == 40 && (kernel == "aarch64" || kernel == "arm64" || strings.HasPrefix(kernel, "armv7")):
		return "linux/armv7"
	case class == 2 && order == 1 && machine == 62 && kernel == "x86_64":
		return "linux/amd64"
	case class == 1 && order == 1 && machine == 8 && strings.HasPrefix(kernel, "mips"):
		return "linux/mipsle"
	case class == 1 && order == 2 && machine == 8 && strings.HasPrefix(kernel, "mips"):
		return "linux/mips"
	default:
		return ""
	}
}

func extractKey(text, prefix string) string {
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, prefix) {
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, prefix))
			return strings.Trim(val, `'"`)
		}
	}
	return ""
}

func parseDFFreeMB(line string) int {
	fields := strings.Fields(line)
	if len(fields) < 4 {
		return 0
	}
	availKB, err := strconv.Atoi(fields[3])
	if err != nil {
		return 0
	}
	return availKB / 1024
}

func parseDirectoryMB(output, directory string) int {
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[1] == directory {
			if blocks, err := strconv.Atoi(fields[0]); err == nil && blocks >= 0 {
				return blocks / 1024
			}
		}
	}
	return 0
}
