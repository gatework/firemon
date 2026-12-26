package inventory_test

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
)

func TestAppliedVerifiesResult(t *testing.T) {
	t.Parallel()
	inv := lab(t)
	q := request("10.1.0.4", "10.2.0.5", "tcp/443")
	plans, err := inv.Plan(design.Intent{Src: q.Src, Dst: q.Dst, Service: q.Service, Name: "WEB"})
	if err != nil || len(plans) != 1 || !plans[0].Plan.Ready() {
		t.Fatalf("fixture: %v, %d plans", err, len(plans))
	}
	after, err := inv.Applied(plans)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := after.Applied(plans); !errors.Is(err, design.ErrPlanChanged) {
		t.Errorf("wrong baseline: %v", err)
	}
	p := plans[0].Plan
	p.Changes = append(p.Changes, design.AddAddress{Address: firemon.Address{Name: "not-reviewed", Entries: []firemon.AddressEntry{firemon.HostEntry(netip.MustParseAddr("203.0.113.9"))}}})
	if _, err := inv.Applied(plans); !errors.Is(err, design.ErrPlanChanged) {
		t.Errorf("modified result: %v", err)
	}
}

func TestInventoryRetainsProtection(t *testing.T) {
	t.Parallel()
	fw := firewall(t, []link{{"e0", "internet", "203.0.113.2/30"}, {"e1", "users", "10.1.0.1/16"}}, []route{{"0.0.0.0/0", "203.0.113.1"}})
	opt := inventory.Options{Zones: []inventory.ZoneBinding{{Firewall: "fw", Zone: "users", Protected: true, Networks: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}}}}
	inv, err := inventory.New([]inventory.Member{{Name: "fw", Firewall: fw}}, opt)
	if err != nil {
		t.Fatal(err)
	}
	opt.Zones[0].Networks[0] = netip.MustParsePrefix("192.0.2.0/24")
	opt.Zones[0].Firewall = "different"
	if _, _, err := inv.At(now); err != nil {
		t.Errorf("observation lost its original inventory: %v", err)
	}
	replayed, err := inv.Applied(nil)
	if err != nil {
		t.Fatal(err)
	}
	trace, err := replayed.Locate(request("10.1.0.4", "198.51.100.80", "tcp/443"))
	if err != nil || len(trace.Crossings) != 1 || len(trace.Crossings[0].Basis) == 0 || !trace.Crossings[0].Basis[0].Source {
		t.Errorf("protection not preserved: %v, %d crossings", err, len(trace.Crossings))
	}
}

func TestAppliedVerifiesUnchangedHop(t *testing.T) {
	t.Parallel()
	base := lab(t, firemon.SecurityRuleSpec{ID: "allow", Action: firemon.ActionPermit})
	cfg := base.Firewall("core").Config()
	end := now.Add(time.Hour)
	cfg.Schedules = []firemon.Schedule{{Name: "window", Windows: []firemon.TimeWindow{{Start: now, End: end}}}}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.New([]inventory.Member{{Name: "core", Firewall: fw}}, inventory.Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	q := request("10.1.0.4", "10.2.0.5", "tcp/443")
	plans, err := inv.Plan(design.Intent{Src: q.Src, Dst: q.Dst, Service: q.Service, Schedule: "window"})
	if err != nil || len(plans) != 1 || plans[0].Plan.Status != design.StatusNoChange {
		t.Fatalf("fixture: %v, %d plans", err, len(plans))
	}
	after, err := inv.AppliedContext(t.Context(), plans)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(after.Devices("core"), inv.Devices("core")) {
		t.Fatal("unchanged hop lost its evidence")
	}
	expired, _, err := inv.At(end)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := expired.AppliedContext(t.Context(), plans); !errors.Is(err, design.ErrPlanChanged) {
		t.Fatalf("expired approval accepted: %v", err)
	}
}
