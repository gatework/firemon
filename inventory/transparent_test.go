package inventory_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
)

// bridge builds a transparent firewall: two layer-2 zones with one port
// each, management routing only, and rules between the zones.
func bridge(t *testing.T, rules ...firemon.SecurityRuleSpec) *firemon.Firewall {
	t.Helper()
	cfg := &firemon.Config{
		Vendor:         firemon.VendorHillstone,
		Semantics:      firemon.Semantics{InterzoneAction: firemon.ActionDeny, IntrazoneAction: firemon.ActionDeny, DefaultVirtualRouter: "mgt-vr"},
		VirtualRouters: []firemon.VirtualRouter{{Name: "mgt-vr"}},
		Zones: []firemon.Zone{
			{Name: "l2-trust", Mode: firemon.ZoneModeLayer2}, {Name: "l2-untrust", Mode: firemon.ZoneModeLayer2},
			{Name: "l2-dmz", Mode: firemon.ZoneModeLayer2}, {Name: "mgt", Mode: firemon.ZoneModeLayer3, VirtualRouter: "mgt-vr"},
		},
		Interfaces: []firemon.Interface{
			{Name: "x24", Zone: "l2-trust"}, {Name: "x25", Zone: "l2-untrust"},
			{Name: "MGT0", Zone: "mgt", VirtualRouter: "mgt-vr", Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.203/24")}},
		},
		Routes: []firemon.Route{{VirtualRouter: "mgt-vr", Destination: netip.MustParsePrefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("192.0.2.1")}},
		Rules:  rules,
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return fw
}

func TestTransparentClusters_ProtectedZonesLocateBothSides(t *testing.T) {
	t.Parallel()
	permit := firemon.SecurityRuleSpec{ID: "1", Action: firemon.ActionPermit, From: []string{"l2-untrust"}, To: []string{"l2-trust"}}
	out := firemon.SecurityRuleSpec{ID: "2", Action: firemon.ActionPermit, From: []string{"l2-trust"}, To: []string{"l2-untrust"}}
	members := []inventory.Member{
		{Name: "lab-b-fw02", Cluster: "LAB-B", Firewall: bridge(t)}, // backup: no rules
		{Name: "lab-b-fw01", Cluster: "LAB-B", Firewall: bridge(t, permit, out), DeclaredRole: inventory.RoleActive},
		{Name: "lab-a-fw01", Cluster: "LAB-A", Firewall: bridge(t, permit, out), DeclaredRole: inventory.RoleActive},
		{Name: "lab-a-fw02", Cluster: "LAB-A", Firewall: bridge(t)},
	}
	prot := func(fw string, nets ...string) inventory.Protection {
		p := inventory.Protection{Firewall: fw, Zone: "l2-trust"}
		for _, n := range nets {
			p.Networks = append(p.Networks, netip.MustParsePrefix(n))
		}
		return p
	}
	protections := []inventory.Protection{prot("lab-b-fw01", "10.50.0.0/16", "10.54.0.0/16"), prot("lab-a-fw01", "10.40.0.0/16")}
	// Without a binding for the far side a transparent firewall cannot
	// tell where the other end is, and says so.
	bare, err := inventory.New(members, inventory.Options{Now: func() time.Time { return now }, Protections: protections})
	if err != nil {
		t.Fatal(err)
	}
	if tr, err := bare.Locate(request("10.40.30.5", "10.50.116.25", "tcp/9600")); err != nil || len(tr.Crossings) != 0 || len(tr.ZonesNeeded) != 2 {
		t.Fatalf("far side unbound: %v %v zones needed %v", names(tr), err, tr.ZonesNeeded)
	}
	untrust := func(fw string) inventory.ZoneBinding {
		return inventory.ZoneBinding{Firewall: fw, Zone: "l2-untrust", Networks: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}
	}
	inv, err := inventory.New(members, inventory.Options{
		Now:         func() time.Time { return now },
		Protections: protections,
		Zones:       []inventory.ZoneBinding{untrust("lab-b-fw01"), untrust("lab-a-fw01")},
	})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := inv.Locate(request("10.40.30.5", "10.50.116.25", "tcp/9600"))
	if err != nil {
		t.Fatal(err)
	}
	got := names(tr)
	want := []string{"lab-a-fw01(l2-trust>l2-untrust)", "lab-b-fw01(l2-untrust>l2-trust)"}
	if len(got) != 2 || got[0] != want[0] || got[1] != want[1] || tr.Verdict.String() != "allowed" {
		t.Fatalf("each cluster on its active member, the far end through its bound zone: %v %s", got, tr.Verdict)
	}
	same, err := inv.Locate(request("10.50.1.1", "10.54.1.1", "tcp/22"))
	if err != nil {
		t.Fatal(err)
	}
	if len(same.Crossings) != 0 || len(same.Inside) != 1 || same.Inside[0].Zone != "l2-trust" {
		t.Fatalf("both ends behind l2-trust do not cross: %+v", same)
	}
}

func TestInventory_PlanOnlyCrossedParts(t *testing.T) {
	t.Parallel()
	members := []inventory.Member{
		{Name: "lab-b-fw01", Cluster: "LAB-B", Firewall: bridge(t), DeclaredRole: inventory.RoleActive},
		{Name: "lab-a-fw01", Cluster: "LAB-A", Firewall: bridge(t), DeclaredRole: inventory.RoleActive},
	}
	inv, err := inventory.New(members, inventory.Options{
		Now: func() time.Time { return now },
		Protections: []inventory.Protection{
			{Firewall: "lab-b-fw01", Zone: "l2-trust", Networks: []netip.Prefix{netip.MustParsePrefix("10.50.0.0/16"), netip.MustParsePrefix("10.54.0.0/16")}},
			{Firewall: "lab-a-fw01", Zone: "l2-trust", Networks: []netip.Prefix{netip.MustParsePrefix("10.40.0.0/16")}},
		},
		Zones: []inventory.ZoneBinding{
			{Firewall: "lab-b-fw01", Zone: "l2-untrust", Networks: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}},
			{Firewall: "lab-a-fw01", Zone: "l2-untrust", Networks: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := request("10.50.1.0/24,10.40.1.0/24", "10.54.1.1", "tcp/22")
	plans, err := inv.Plan(design.Intent{Src: req.Src, Dst: req.Dst, Service: req.Service, Name: "req"})
	if err != nil {
		t.Fatal(err)
	}
	inside := netip.MustParseAddr("10.50.1.1")
	if len(plans) == 0 {
		t.Fatal("the crossing part needs a design")
	}
	for _, p := range plans {
		if p.Part.Src.Contains(inside) {
			t.Fatalf("%s designs traffic that stays behind l2-trust: %v", p.Cluster, p.Part.Src)
		}
	}
}

func TestNATLookupUsesTransparentBindings(t *testing.T) {
	t.Parallel()
	cfg := bridge(t).Config()
	cfg.Semantics.NATOrder = firemon.NATOrderSeparate
	cfg.NATRules = []firemon.NATRuleSpec{{ID: "source", From: []string{"l2-trust"}, To: []string{"l2-untrust"}, TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr("192.0.2.5")))}}}}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	client := netip.MustParsePrefix("10.40.30.0/24")
	opts := inventory.Options{Protections: []inventory.Protection{{Firewall: "bridge", Zone: "l2-trust", Networks: []netip.Prefix{client}}},
		Zones: []inventory.ZoneBinding{{Firewall: "bridge", Zone: "l2-untrust", Networks: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}}}}
	req := request("10.40.30.8", "203.0.113.10", "tcp/443")
	for _, test := range []struct {
		conflict bool
		want     query.NATState
	}{{false, query.NATStateActive}, {true, query.NATStatePossible}} {
		if test.conflict {
			opts.Zones = append(opts.Zones, inventory.ZoneBinding{Firewall: "bridge", Zone: "l2-dmz", Networks: []netip.Prefix{client}})
		}
		inv, err := inventory.New([]inventory.Member{{Name: "bridge", Firewall: fw}}, opts)
		if err != nil {
			t.Fatal(err)
		}
		lookup := inventory.NATQuery{Address: req.Src, Source: req.Src, Destination: req.Dst, Service: req.Service, ClusterID: "bridge", IncludeRules: true}
		result, err := inv.LookupNAT(t.Context(), lookup)
		if err != nil || len(result.RuleEvidence) != 1 {
			t.Fatalf("lookup: %+v, %v", result, err)
		}
		got := result.RuleEvidence[0].Entries
		if len(got) != 1 || got[0].State != test.want || got[0].VirtualRouter != "mgt-vr" {
			t.Errorf("conflict=%v: %+v", test.conflict, got)
		}
		lookup.Address = req.Dst
		if got, err := inv.LookupNAT(t.Context(), lookup); err != nil || len(got.RuleEvidence) != 0 {
			t.Errorf("remote address cannot satisfy the source zone: %+v", got)
		}
	}
}
