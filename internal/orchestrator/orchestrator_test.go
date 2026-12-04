package orchestrator_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/disfelz/unblock/internal/drivers"
	"github.com/disfelz/unblock/internal/drivers/miwifi"
	"github.com/disfelz/unblock/internal/engines"
	"github.com/disfelz/unblock/internal/engines/singbox"
	"github.com/disfelz/unblock/internal/orchestrator"
	"github.com/disfelz/unblock/internal/probe"
	"github.com/disfelz/unblock/internal/transport"
)

func TestPreparationAndLiveGate(t *testing.T) {
	var stages []string
	o := orchestrator.New(drivers.NewRegistry(miwifi.New()), singbox.New(), singbox.Upstream, func(ev orchestrator.ProgressEvent) { stages = append(stages, ev.Stage) })
	p := &probe.DevicePassport{OSType: probe.OSMiWiFiStock, Model: "RA72", FirmwareVersion: "1.0.122", HasTProxy: true, Firewall: probe.FirewallIptables, UserspaceArch: "linux/arm64", Host: "192.168.31.1"}
	r := orchestrator.Request{PilotIP: "192.168.31.22", Profile: engines.ConfigRequest{Mode: engines.ModeGlobal, ProxyURI: "trojan://synthetic-secret@198.51.100.7"}}
	plan, err := o.Prepare(t.Context(), p, r, false)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(plan)
	if err != nil || strings.Contains(string(data), "synthetic-secret") || strings.Contains(string(data), "rules-up") {
		t.Fatal("internal configuration leaked in report")
	}
	if plan.Status != "prepared" || plan.Plan.Mechanism != "iptables" || strings.Join(stages, ",") != "compatibility,config,done" {
		t.Fatal("invalid progress or report")
	}

	if _, err := o.ApplyPilot(t.Context(), transport.Config{}, r, false); err == nil || !strings.Contains(err.Error(), "подтверждение") {
		t.Fatal("unconfirmed pilot not blocked")
	}
}
