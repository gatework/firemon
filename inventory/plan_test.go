package inventory_test

import (
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
)

func TestPlanTraceBindsLocatedRequest(t *testing.T) {
	t.Parallel()
	inv := lab(t)
	for _, tc := range []struct {
		name   string
		mutate func(*inventory.Trace, *design.Intent)
	}{
		{"request narrowed", func(_ *inventory.Trace, i *design.Intent) { i.Src = request("10.1.0.4", "", "").Src }},
		{"requested application", func(_ *inventory.Trace, i *design.Intent) { i.Applications = []string{"ssl"} }},
		{"wrong user", func(_ *inventory.Trace, i *design.Intent) { i.Users = []string{"admin"} }},
		{"wrong zone", func(_ *inventory.Trace, i *design.Intent) { i.ToZone = "internet" }},
		{"wrong time", func(tr *inventory.Trace, _ *design.Intent) { tr.At = tr.At.Add(time.Hour) }},
		{"wrong member", func(tr *inventory.Trace, _ *design.Intent) { tr.Crossings[0].Firewall = "standby" }},
		{"fabricated part", func(tr *inventory.Trace, _ *design.Intent) {
			tr.Crossings[0].Crossed[0].Service = request("", "", "tcp/80").Service
		}},
		{"removed crossing", func(tr *inventory.Trace, _ *design.Intent) { tr.Crossings = nil }},
		{"reconstructed trace", func(tr *inventory.Trace, _ *design.Intent) { *tr = inventory.Trace{At: tr.At, Crossings: tr.Crossings} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			q := request("10.1.0.4,10.1.0.5", "10.2.0.5", "tcp/443")
			tr, err := inv.Locate(q)
			if err != nil || len(tr.Crossings) != 1 || len(tr.Crossings[0].Crossed) != 1 {
				t.Fatalf("fixture: %v, %d crossings", err, len(tr.Crossings))
			}
			in := design.Intent{Src: q.Src, Dst: q.Dst, Service: q.Service}
			tc.mutate(&tr, &in)
			if got, err := inv.PlanTrace(tr, in); err == nil || len(got) != 0 {
				t.Fatalf("unbound trace produced %d plans: %v", len(got), err)
			}
		})
	}
}

func TestPlanTraceRejectsDifferentSnapshot(t *testing.T) {
	t.Parallel()
	inv := lab(t)
	q := request("10.1.0.4", "10.2.0.5", "tcp/443")
	q.Users = []string{"ops"}
	tr, err := inv.Locate(q)
	if err != nil {
		t.Fatal(err)
	}
	in := design.Intent{Src: q.Src, Dst: q.Dst, Service: q.Service, Users: q.Users}
	other := lab(t, firemon.SecurityRuleSpec{ID: "old", Action: firemon.ActionPermit})
	if _, err := other.PlanTrace(tr, in); err == nil {
		t.Error("accepted a different baseline")
	}
	fixed, _, err := inv.At(tr.At.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fixed.PlanTrace(tr, in); err == nil {
		t.Error("accepted a different fixed clock")
	}
	q.Users[0] = "other"
	if _, err := inv.PlanTrace(tr, in); err == nil {
		t.Error("captured selector aliased caller memory")
	}
}
