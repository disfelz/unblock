package drivers

import (
	"errors"

	"github.com/disfelz/unblock/internal/probe"
)

type Registry struct{ drivers []RouterDriver }

func NewRegistry(list ...RouterDriver) *Registry { return &Registry{drivers: list} }
func (r *Registry) Resolve(p *probe.DevicePassport) (RouterDriver, error) {
	if p != nil {
		for _, d := range r.drivers {
			if d.Supports(p) {
				return d, nil
			}
		}
	}
	return nil, errors.New("для этой модели и прошивки доступна диагностика")
}
