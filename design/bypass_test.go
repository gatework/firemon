package design_test

import (
	"slices"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/traffic"
)

// A port-only exception cannot establish the application it would override.
func TestPlan_OverrideRequiresApplicationEvidence(t *testing.T) {
	t.Parallel()
	anyAddr := []firemon.AddressRef{inline("0.0.0.0/0")}
	app := rule("12", firemon.ActionDeny, "trust", "dmz", anyAddr, anyAddr, "tcp/22")
	app.Conditions = []firemon.Condition{firemon.ApplicationCondition("SSH")}
	cfg := lab(
		rule("1", firemon.ActionPermit, "trust", "dmz", []firemon.AddressRef{inline("10.0.9.0/24")}, anyAddr, "HTTPS"),
		app,
		rule("78", firemon.ActionDeny, "trust", "dmz", anyAddr, anyAddr, "tcp/22"),
	)
	cfg.Services = append(cfg.Services, firemon.Service{Name: "tcp/22", Entries: []firemon.ServiceEntry{firemon.PortEntry(traffic.ProtocolTCP, traffic.Port(22))}})
	in := intent(t, "10.0.1.5", "172.16.0.10", "tcp/22")
	in.Override = true
	p := plan(t, cfg, in)
	if p.Ready() || len(p.Changes) > 0 || !slices.ContainsFunc(p.Conflicts, func(c design.Conflict) bool { return c.RuleID == "12" }) {
		t.Fatalf("unknown application authorized: %+v", p)
	}
}
