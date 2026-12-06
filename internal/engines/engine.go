package engines

import "github.com/disfelz/unblock/internal/probe"

type RoutingMode string

const (
	ModeSelective RoutingMode = "selective"
	ModeGlobal    RoutingMode = "global"
)

type ConfigRequest struct {
	PilotLogging   bool        `json:"-"`
	UseIpset       bool        `json:"-"`
	Mode           RoutingMode `json:"mode"`
	ProxyURI       string      `json:"proxy_uri"`
	WireGuard      string      `json:"wireguard"`
	UpstreamIP     string      `json:"upstream_ip"`
	Preset         string      `json:"preset"`
	DomainSuffixes []string    `json:"domain_suffixes"`
	TProxyPort     int         `json:"tproxy_port"`
}

type Engine interface {
	Name() string
	GenerateConfig(*probe.DevicePassport, ConfigRequest) ([]byte, error)
}
