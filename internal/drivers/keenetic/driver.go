package keenetic

import (
	"github.com/disfelz/unblock/internal/artifacts"
	"github.com/disfelz/unblock/internal/drivers"
	"github.com/disfelz/unblock/internal/probe"
)

type Driver struct{}

func New() *Driver                                         { return &Driver{} }
func (*Driver) Name() string                               { return "keenetic_entware" }
func (*Driver) AutostartMode(*probe.DevicePassport) string { return "entware_init" }

func (*Driver) Supports(p *probe.DevicePassport) bool {
	return p != nil && p.OSType == probe.OSKeeneticEntware
}

func (*Driver) SupportsPermanent(p *probe.DevicePassport) bool {
	return p != nil && p.OSType == probe.OSKeeneticEntware && (p.HasEntware || p.PersistentDir == "/opt/etc/unblock")
}

func (d *Driver) Plan(p *probe.DevicePassport, n drivers.Network) (drivers.Plan, error) {
	base := "/opt/etc/unblock"
	if p != nil && p.PersistentDir != "" {
		base = p.PersistentDir
	}
	return drivers.Render(d.Name(), base, p, n, false)
}

func (d *Driver) PermanentPlan(p *probe.DevicePassport, n drivers.Network, strategy artifacts.StorageStrategy) (drivers.Plan, error) {
	base := "/opt/etc/unblock"
	if p != nil && p.PersistentDir != "" {
		base = p.PersistentDir
	}
	return drivers.RenderPermanent(d.Name(), base, d.AutostartMode(p), p, n, strategy)
}
