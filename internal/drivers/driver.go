package drivers

import (
	"errors"
	"net/netip"
	"regexp"

	"github.com/disfelz/unblock/internal/artifacts"
	"github.com/disfelz/unblock/internal/probe"
)

var safeIface = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,32}$`)

type Plan struct {
	Driver            string                    `json:"driver"`
	Directory         string                    `json:"directory"`
	Mechanism         string                    `json:"mechanism"` // tun_iptables | tun_nftables | iptables | nftables | tun
	LANInterface      string                    `json:"lan_interface"`
	StorageStrategy   artifacts.StorageStrategy `json:"storage_strategy,omitempty"`
	BinaryPath        string                    `json:"binary_path,omitempty"`
	RuntimeBinaryPath string                    `json:"runtime_binary_path,omitempty"`
	PilotOnly         bool                      `json:"pilot_only"`
	Permanent         bool                      `json:"permanent"`
	AutostartMode     string                    `json:"autostart_mode,omitempty"`
	Files             map[string]string         `json:"-"`
}

type Network struct {
	Upstream       netip.Addr
	Pilot          netip.Addr
	RouterIP       netip.Addr
	Port           int
	LANInterface   string
	WholeLAN       bool
	UseIpset       bool
	DnsmasqConfDir string
	Domains        []string
	StaticCIDRs    []string
}

func (n Network) Iface() string {
	if n.LANInterface != "" && safeIface.MatchString(n.LANInterface) {
		return n.LANInterface
	}
	return "br-lan"
}

func (n Network) Validate() error {
	if !n.Upstream.Is4() || !n.Upstream.IsGlobalUnicast() || n.Port < 1024 || n.Port > 65535 {
		return errors.New("требуются корректный IPv4 upstream и допустимый порт")
	}
	if !n.WholeLAN {
		if !n.Pilot.Is4() || !n.Pilot.IsPrivate() || n.Pilot == n.Upstream {
			return errors.New("требуются адреса IPv4 upstream и отдельного частного LAN-клиента, а также допустимый порт")
		}
	}
	if n.LANInterface != "" && !safeIface.MatchString(n.LANInterface) {
		return errors.New("некорректное имя LAN-интерфейса")
	}
	return nil
}

type RouterDriver interface {
	Name() string
	AutostartMode(p *probe.DevicePassport) string
	Supports(p *probe.DevicePassport) bool
	SupportsPermanent(p *probe.DevicePassport) bool
	Plan(p *probe.DevicePassport, n Network) (Plan, error)
	PermanentPlan(p *probe.DevicePassport, n Network, strategy artifacts.StorageStrategy) (Plan, error)
}
