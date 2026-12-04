package generic

import (
	"github.com/disfelz/unblock/internal/artifacts"
	"github.com/disfelz/unblock/internal/drivers"
	"github.com/disfelz/unblock/internal/probe"
)

type Driver struct{}

func New() *Driver           { return &Driver{} }
func (*Driver) Name() string { return "generic_linux" }

func (*Driver) AutostartMode(p *probe.DevicePassport) string {
	if p != nil && p.HasSystemd {
		return "generic_systemd"
	}
	if p != nil && p.HasProcd {
		return "openwrt_procd"
	}
	return "rc_local"
}

func (*Driver) Supports(p *probe.DevicePassport) bool {
	if p == nil {
		return false
	}
	if p.OSType != probe.OSGenericLinux && p.OSType != probe.OSUnknown {
		return false
	}
	return p.HasIP && ((p.HasTProxy && (p.Firewall == probe.FirewallIptables || p.Firewall == probe.FirewallNftables)) || p.HasTun)
}

func (d *Driver) SupportsPermanent(p *probe.DevicePassport) bool {
	return d.Supports(p) && p.PersistentDir != "" && p.PersistentDir != "/tmp/unblock"
}

func (d *Driver) Plan(p *probe.DevicePassport, n drivers.Network) (drivers.Plan, error) {
	base := "/opt/unblock"
	if p != nil && p.PersistentDir != "" {
		base = p.PersistentDir
	}
	return drivers.Render(d.Name(), base, p, n, p != nil && p.HasProcd)
}

func (d *Driver) PermanentPlan(p *probe.DevicePassport, n drivers.Network, strategy artifacts.StorageStrategy) (drivers.Plan, error) {
	base := "/opt/unblock"
	if p != nil && p.PersistentDir != "" {
		base = p.PersistentDir
	}
	return drivers.RenderPermanent(d.Name(), base, d.AutostartMode(p), p, n, strategy)
}
