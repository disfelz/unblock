package asuswrt

import (
	"github.com/disfelz/unblock/internal/artifacts"
	"github.com/disfelz/unblock/internal/drivers"
	"github.com/disfelz/unblock/internal/probe"
)

type Driver struct{}

func New() *Driver                                         { return &Driver{} }
func (*Driver) Name() string                               { return "asuswrt" }
func (*Driver) AutostartMode(*probe.DevicePassport) string { return "asuswrt_jffs" }

func (*Driver) Supports(p *probe.DevicePassport) bool {
	return p != nil && p.OSType == probe.OSAsuswrt
}

func (*Driver) SupportsPermanent(p *probe.DevicePassport) bool {
	return p != nil && p.OSType == probe.OSAsuswrt
}

func (d *Driver) Plan(p *probe.DevicePassport, n drivers.Network) (drivers.Plan, error) {
	base := "/jffs/unblock"
	if p != nil && p.PersistentDir != "" {
		base = p.PersistentDir
	}
	return drivers.Render(d.Name(), base, p, n, false)
}

func (d *Driver) PermanentPlan(p *probe.DevicePassport, n drivers.Network, strategy artifacts.StorageStrategy) (drivers.Plan, error) {
	base := "/jffs/unblock"
	if p != nil && p.PersistentDir != "" {
		base = p.PersistentDir
	}
	return drivers.RenderPermanent(d.Name(), base, d.AutostartMode(p), p, n, strategy)
}
