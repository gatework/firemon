package inventory_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// A route toward another firewall of the inventory does not make the
// routing firewall the owner of the networks behind it.
func TestInventory_DerivedClaimsSkipRoutesToMembers(t *testing.T) {
	t.Parallel()
	tr, err := lab(t).Locate(request("10.5.0.1", "192.168.10.5", "tcp/22"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range tr.Crossings {
		if c.Firewall == "edge" {
			t.Fatalf("edge owns 10.5.0.1 through its route to core: %v", names(tr))
		}
	}
}

func TestInventory_UnselectedRoutingContext(t *testing.T) {
	t.Parallel()
	// The branch has no data-plane networks in the vendor's default VR.
	cfg := firewall(t, []link{{"clients", "inside", "192.0.2.1/24"}, {"wan", "outside", "203.0.113.1/30"},
		{"management", "mgt", "10.10.10.1/24"}}, []route{{"0.0.0.0/0", "203.0.113.2"}},
		firemon.SecurityRuleSpec{ID: "72", Action: firemon.ActionDeny}).Config()
	cfg.VirtualRouters = append(cfg.VirtualRouters, firemon.VirtualRouter{Name: "branch-vr"})
	for i := range cfg.Interfaces {
		cfg.Interfaces[i].VirtualRouter = "branch-vr"
		cfg.Interfaces[i].Management = cfg.Interfaces[i].Name == "management"
	}
	cfg.Routes[0].VirtualRouter = "branch-vr"
	branch, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	edge := firewall(t, []link{{"web", "servers", "198.51.100.1/24"}, {"wan", "outside", "203.0.113.2/24"}, {"tenant", "tenant", "192.0.2.129/25"}},
		[]route{{"0.0.0.0/0", "203.0.113.254"}, {"192.0.2.99/32", "203.0.113.1"}}, firemon.SecurityRuleSpec{ID: "web-in", Action: firemon.ActionPermit})
	members := []inventory.Member{{Name: "branch", Firewall: branch}, {Name: "edge", Firewall: edge}}
	for _, tc := range []struct {
		name, src, dst, vr string
		bind, source       bool
		want               access.FlowStatus
	}{
		{"source needs a VR", "192.0.2.7", "198.51.100.80", "", false, true, access.FlowIndeterminate},
		{"destination needs a VR", "198.51.100.80", "192.0.2.7", "", false, false, access.FlowIndeterminate},
		{"neither end selected", "192.0.2.7", "100.64.0.9", "", false, true, access.FlowIndeterminate},
		{"default owner already covers source", "192.0.2.200", "198.51.100.80", "", false, false, access.FlowAllowed},
		{"physical handoff locates destination VR", "198.51.100.80", "192.0.2.99", "", false, false, access.FlowNeedChange},
		{"selected source VR", "192.0.2.7", "198.51.100.80", "branch-vr", false, true, access.FlowNeedChange},
		{"inventory binding", "192.0.2.7", "198.51.100.80", "", true, true, access.FlowNeedChange},
		{"other VR management interface", "10.10.10.5", "198.51.100.80", "", false, false, access.FlowAllowed},
		{"other VR default route", "100.64.0.9", "198.51.100.80", "", false, false, access.FlowAllowed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var opts inventory.Options
			if tc.bind {
				opts.Protections = []inventory.Protection{{Firewall: "branch", VirtualRouter: "branch-vr", Zone: "inside", Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}}
			}
			inv, err := inventory.New(members, opts)
			if err != nil {
				t.Fatal(err)
			}
			req := request(tc.src, tc.dst, "tcp/80")
			req.VirtualRouter = tc.vr
			tr, err := inv.Locate(req)
			if err != nil {
				t.Fatal(err)
			}
			flows := access.Flows(tr, nil, []traffic.AddressSet{req.Src}, []traffic.AddressSet{req.Dst}, req.Service)
			if len(flows) != 1 || flows[0].Status != tc.want {
				t.Fatalf("flows = %+v, want %v", flows, tc.want)
			}
			if tc.want == access.FlowIndeterminate {
				i := slices.IndexFunc(tr.Crossings, func(c inventory.Crossing) bool { return c.Cluster == "branch" })
				if tr.Verdict != query.VerdictIndeterminate || i < 0 || !tr.Excluded.Src.IsEmpty() || !tr.Excluded.Dst.IsEmpty() {
					t.Fatalf("unexpected trace %+v", tr)
				}
				c := tr.Crossings[i]
				if len(c.Crossed) != 0 || len(c.ZoneConflicts) != 1 || !c.ZoneConflicts[0].UnselectedVR ||
					c.ZoneConflicts[0].Source != tc.source || c.ZoneConflicts[0].VirtualRouter != "branch-vr" {
					t.Fatalf("unselected VR evaluated or missing evidence: %+v", c)
				}
			}
		})
	}
	t.Run("only addresses without candidates are excluded", func(t *testing.T) {
		t.Parallel()
		inv, err := inventory.New(members, inventory.Options{})
		if err != nil {
			t.Fatal(err)
		}
		req := request("192.0.2.7", "100.64.0.9", "tcp/80")
		neighbor := traffic.NewAddressSet(netip.MustParsePrefix("100.64.0.10/32"))
		sources := []traffic.AddressSet{req.Src, neighbor}
		req.Src = req.Src.Union(neighbor)
		tr, err := inv.Locate(req)
		if err != nil {
			t.Fatal(err)
		}
		flows := access.Flows(tr, nil, sources, []traffic.AddressSet{req.Dst}, req.Service)
		if !tr.Excluded.Src.Equal(neighbor) || !tr.Excluded.Dst.Equal(req.Dst) || len(flows) != 2 ||
			flows[0].Status != access.FlowIndeterminate || flows[1].Status != access.FlowUnlocated {
			t.Fatalf("excluded %+v, flows %+v", tr.Excluded, flows)
		}
	})
}

// Zones named by the request locate the path: it crosses the firewall
// even though no interfaces are compared.
func TestInventory_RequestZonesCross(t *testing.T) {
	t.Parallel()
	req := request("10.1.0.5", "10.2.0.9", "tcp/22")
	req.FromZone, req.ToZone = "users", "servers"
	tr, err := lab(t).Locate(req)
	if err != nil {
		t.Fatal(err)
	}
	if got := names(tr); len(got) != 1 || got[0] != "core(users>servers)" {
		t.Fatalf("crossings %v", got)
	}
}

// Forwarding routes do not extend a declared protection.
func TestInventory_RoutesRespectDeclaredProtection(t *testing.T) {
	t.Parallel()
	core := firewall(t,
		[]link{{"c0", "transit", "10.0.0.2/30"}, {"c1", "users", "10.1.0.1/16"}, {"c2", "servers", "10.2.0.1/16"}},
		[]route{{"0.0.0.0/0", "10.0.0.1"}, {"10.9.0.0/16", "10.1.0.254"}, {"10.8.0.0/16", "10.2.0.254"}})
	inv, err := inventory.New([]inventory.Member{{Name: "core", Firewall: core}}, inventory.Options{
		Now:   func() time.Time { return now },
		Zones: []inventory.ZoneBinding{{Firewall: "core", Zone: "users", Networks: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}, Protected: true}},
	})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := inv.Locate(request("10.9.0.5", "10.0.0.1", "tcp/22"))
	if err != nil || len(tr.Crossings) != 0 {
		t.Fatalf("10.9.0.5 outside declared protection: %v %v excluded %+v", names(tr), err, tr.Excluded)
	}
	tr, err = inv.Locate(request("10.8.0.5", "10.0.0.1", "tcp/22"))
	if err != nil || len(tr.Crossings) != 0 {
		t.Fatalf("10.8.0.5 is routed through an unprotected zone: %v %v", names(tr), err)
	}
}

func TestInventory_ExcludeRouteOwnership(t *testing.T) {
	t.Parallel()
	fw := firewall(t, []link{{"in", "users", "192.0.2.1/24"}, {"out", "wan", "203.0.113.1/24"}}, []route{{"10.0.0.0/8", "192.0.2.2"}})
	inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: fw}}, inventory.Options{ExcludeRouteOwnership: []netip.Prefix{netip.MustParsePrefix("10.9.0.0/16")}})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := inv.Locate(request("10.9.1.5,10.8.1.5", "198.51.100.5", "tcp/3306"))
	if err != nil || tr.Excluded.Src.String() != "10.9.1.5" {
		t.Fatalf("excluded %s, err %v", tr.Excluded.Src, err)
	}
	if len(tr.Crossings) != 1 || len(tr.Crossings[0].Basis) != 1 || tr.Crossings[0].Basis[0].Addresses.String() != "10.8.1.5" {
		t.Fatalf("crossings %+v", tr.Crossings)
	}
}

func TestInventory_AggregateAndDeclaredOnlyOwnership(t *testing.T) {
	t.Parallel()
	fw := firewall(t, []link{{"in", "users", "192.0.2.1/24"}, {"out", "wan", "203.0.113.1/24"}}, []route{{"10.0.0.0/8", "192.0.2.2"}, {"10.8.0.0/16", "192.0.2.3"}, {"0.0.0.0/0", "203.0.113.2"}})
	for _, declared := range []bool{false, true} {
		opts := inventory.Options{
			IgnoreOwnershipRoutes: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")},
		}
		if declared {
			opts.Zones = []inventory.ZoneBinding{{Firewall: "edge", Zone: "users", Protected: true, Networks: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}}
		}
		inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: fw}}, opts)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			src     string
			crossed bool
		}{{"10.242.1.5", false}, {"10.8.1.5", !declared}, {"192.0.2.5", true}} {
			tr, err := inv.Locate(request(tc.src, "198.51.100.5", "tcp/443"))
			if err != nil || (len(tr.Crossings) == 1) != tc.crossed {
				t.Fatalf("declared only %v src %s, crossings %v err %v", declared, tc.src, names(tr), err)
			}
		}
	}
}
