package app

import (
	"errors"
	"github.com/disfelz/unblock/internal/orchestrator"
	"github.com/disfelz/unblock/internal/transport"
	"time"
)

func (a *App) Diagnose(cfg transport.Config, domain string) (*orchestrator.Diagnostic, error) {
	ctx, resolved, done, err := a.beginConnection(cfg, 65*time.Second)
	if err != nil {
		return nil, err
	}
	defer done()
	return a.orch.Diagnose(ctx, resolved, domain)
}
func (a *App) SwitchServer(cfg transport.Config, id string, confirmed bool) (*orchestrator.HealthReport, error) {
	if !confirmed {
		return nil, errors.New("подтвердите смену сервера")
	}
	ctx, resolved, done, err := a.beginConnection(cfg, 3*time.Minute)
	if err != nil {
		return nil, err
	}
	defer done()
	raw, err := a.profileRaw(id)
	if err != nil {
		return nil, err
	}
	return a.orch.SwitchServer(ctx, resolved, raw)
}
