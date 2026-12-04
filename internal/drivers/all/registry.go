package all

import (
	"github.com/disfelz/unblock/internal/drivers"
	"github.com/disfelz/unblock/internal/drivers/asuswrt"
	"github.com/disfelz/unblock/internal/drivers/generic"
	"github.com/disfelz/unblock/internal/drivers/keenetic"
	"github.com/disfelz/unblock/internal/drivers/miwifi"
	"github.com/disfelz/unblock/internal/drivers/openwrt"
)

func DefaultRegistry() *drivers.Registry {
	return drivers.NewRegistry(
		miwifi.New(),
		openwrt.New(),
		keenetic.New(),
		asuswrt.New(),
		generic.New(),
	)
}
