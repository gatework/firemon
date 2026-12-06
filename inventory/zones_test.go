package inventory_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func TestLocate_DeclaredSourceZoneKeepsRoutedIngressPolicy(t *testing.T) {
	t.Parallel()
	cfg := firewall(t, []link{{"in", "users", "10.0.0.1/24"}, {"svc", "servers", "192.0.2.1/24"}, {"wan", "outside", "198.51.100.1/24"}}, nil,
		firemon.SecurityRuleSpec{ID: "ordinary", From: []string{"users"}, To: []string{"servers"}, Action: firemon.ActionPermit}).Config()
	cfg.PolicyBindings = []firemon.PolicyBinding{{Policy: "divert", Interface: "in"}}
	cfg.PolicyRoutes = []firemon.PolicyRoute{{Policy: "divert", ID: "1", Interface: "wan"}}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: fw}}, inventory.Options{Zones: []inventory.ZoneBinding{
		{Firewall: "edge", Zone: "users", Protected: true, Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	req := request("10.0.0.5", "192.0.2.8", "tcp/443")
	trace, err := inv.Locate(req)
	if err != nil || trace.Verdict != query.VerdictDenied || len(trace.Crossings) != 1 || len(trace.Crossings[0].Paths) != 1 {
		t.Fatalf("trace: %+v, %v", trace, err)
	}
	if p := trace.Crossings[0].Paths[0]; p.Ingress != "in" || p.Egress != "wan" || p.PolicyRoute != "divert/1" {
		t.Fatalf("interface-specific forwarding: %+v", p)
	}
	plans, err := inv.PlanTrace(trace, design.Intent{Src: req.Src, Dst: req.Dst, Service: req.Service})
	if err != nil || len(plans) != 1 || !plans[0].Plan.Verified || len(plans[0].Plan.Changes) == 0 {
		t.Fatalf("access plan: %+v, %v", plans, err)
	}
	if err := design.Apply(cfg, plans[0].Plan.Changes); err != nil {
		t.Fatal(err)
	}
	after, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	actual, err := query.New(after, query.Options{}).QueryFromInterface(req, "in")
	if err != nil || actual.Verdict != query.VerdictAllowed {
		t.Fatalf("replayed plan on physical ingress: %+v, %v", actual, err)
	}
}

func TestLocate_Layer3ConflictOnActiveMemberOnly(t *testing.T) {
	t.Parallel()
	links := []link{{"e1", "users", "10.1.0.1/16"}, {"e2", "servers", "10.2.0.1/16"}}
	standby := firewall(t, links, nil)
	active := firewall(t, append(links, link{"e3", "guests", "10.1.3.1/24"}), nil)
	inv, err := inventory.New([]inventory.Member{
		{Name: "a", Cluster: "site", Firewall: standby},
		{Name: "b", Cluster: "site", Firewall: active, DeclaredRole: inventory.RoleActive, Evidence: inventory.Evidence{Source: "snapshot", Snapshot: "b-backup", CollectedAt: now}},
	}, inventory.Options{Zones: []inventory.ZoneBinding{{Firewall: "b", Zone: "users", Protected: true, Networks: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}}}})
	if err != nil {
		t.Fatal(err)
	}
	req := request("10.1.1.8,10.1.3.8", "10.2.0.5", "tcp/443")
	bad := netip.MustParseAddr("10.1.3.8")
	for _, strict := range []bool{false, true} {
		req.Strict = strict
		tr, err := inv.Locate(req)
		if err != nil || len(tr.Crossings) != 1 || tr.Verdict != query.VerdictIndeterminate {
			t.Fatalf("trace: %v %+v", err, tr)
		}
		c := tr.Crossings[0]
		if len(c.ZoneConflicts) != 1 || !c.ZoneConflicts[0].Space.Src.Contains(bad) ||
			c.ZoneConflicts[0].RouteZone != "guests" || c.ZoneConflicts[0].Interface != "e3" ||
			c.Devices[0].Evidence.Snapshot != "b-backup" || c.Devices[0].Evidence.Fingerprint != active.Fingerprint() {
			t.Fatalf("evidence: %+v %+v", c.ZoneConflicts, c.Devices)
		}
		if len(c.Crossed) != 1 || c.Crossed[0].Src.Contains(bad) {
			t.Fatalf("conflicting packets eligible for design: %+v", c.Crossed)
		}
		plans, err := inv.PlanTrace(tr, design.Intent{Src: req.Src, Dst: req.Dst, Service: req.Service, Strict: req.Strict})
		if err != nil || len(plans) != 1 || !plans[0].Plan.Verified || plans[0].Parts[0].Src.Contains(bad) {
			t.Fatalf("clean remainder lacks its own proof: %+v %v", plans, err)
		}
		flows := access.Flows(tr, nil, []traffic.AddressSet{request("10.1.1.8", "10.2.0.5", "tcp/443").Src, traffic.NewAddressSet(netip.PrefixFrom(bad, 32))}, []traffic.AddressSet{req.Dst}, req.Service)
		if len(flows) != 2 || flows[0].Status != access.FlowNeedChange || flows[1].Status != access.FlowIndeterminate {
			t.Fatalf("flow decisions: %+v", flows)
		}
	}
}

func TestLocate_DestinationBindingUsesDeterminateDefaultEgress(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		ecmp bool
		want int
	}{{"unique default", false, 1}, {"alternate default into the bound zone", true, 0}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			links := []link{{"e0", "inside", "10.0.0.1/24"}, {"e1", "wan", "192.0.2.1/30"}, {"e2", "dmz", "198.51.100.1/30"}}
			routes := []route{{"0.0.0.0/0", "192.0.2.2"}}
			if tc.ecmp {
				routes = append(routes, route{"0.0.0.0/0", "198.51.100.2"})
			}
			fw := firewall(t, links, routes)
			zone := inventory.ZoneBinding{Firewall: "fw", Zone: "dmz", Protected: true, Networks: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}}
			inv, err := inventory.New([]inventory.Member{{Name: "fw", Firewall: fw}}, inventory.Options{Zones: []inventory.ZoneBinding{zone}})
			if err != nil {
				t.Fatal(err)
			}
			req := request("10.0.0.9", "203.0.113.20", "tcp/443")
			tr, err := inv.Locate(req)
			if err != nil || len(tr.Crossings) != 1 || len(tr.Crossings[0].ZoneConflicts) != tc.want {
				t.Fatalf("route evidence: %+v, %v", tr, err)
			}
			if tc.want > 0 && (tr.Crossings[0].ZoneConflicts[0].Source || len(tr.Crossings[0].Crossed) != 0) {
				t.Fatal("conflicting destination was designed")
			}
		})
	}
}

func TestLocate_ReverseDefaultKeepsSpecificIngressEvidence(t *testing.T) {
	t.Parallel()
	fw := firewall(t, []link{{"guest", "guest", "10.1.3.1/24"}, {"trust", "trust", "192.0.2.1/24"}, {"lan", "servers", "10.2.0.1/24"}},
		[]route{{"0.0.0.0/0", "10.1.3.2"}})
	zone := inventory.ZoneBinding{Firewall: "fw", Zone: "trust", Protected: true, Networks: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/16")}}
	inv, err := inventory.New([]inventory.Member{{Name: "fw", Firewall: fw}}, inventory.Options{Zones: []inventory.ZoneBinding{zone}})
	if err != nil {
		t.Fatal(err)
	}
	req := request("10.1.3.8,10.1.5.8", "10.2.0.4", "tcp/443")
	tr, err := inv.Locate(req)
	if err != nil || len(tr.Crossings) != 1 {
		t.Fatalf("reverse routes: %v, %v", tr.Crossings, err)
	}
	c := tr.Crossings[0]
	if len(c.ZoneConflicts) != 1 || c.ZoneConflicts[0].Space.Src.String() != "10.1.3.8" ||
		len(c.Crossed) != 1 || c.Crossed[0].Src.String() != "10.1.5.8" {
		t.Fatalf("conflicts %v, eligible %v", c.ZoneConflicts, c.Crossed)
	}
}

func TestLocate_DomainAnswersKeepTheirOwnRoutes(t *testing.T) {
	t.Parallel()
	fw := firewall(t, []link{{"lan", "inside", "10.2.0.1/24"}, {"wan", "outside", "192.0.2.1/30"}}, []route{{"0.0.0.0/0", "192.0.2.2"}})
	inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: fw}}, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	const name = "api.example.com"
	req := request("203.0.113.69", "192.0.2.35", "tcp/443")
	req.Dst = traffic.AddressSet{}
	req.DstDomains = []string{name}
	server, elsewhere := netip.MustParseAddr("10.2.0.44"), netip.MustParseAddr("203.0.113.21")
	req.Resolved = map[string][]netip.Addr{name: {server, elsewhere}}
	tr, err := inv.Locate(req)
	if err != nil || len(tr.Crossings) != 1 || len(tr.Crossings[0].Paths) != 1 || len(tr.UnlocatedDomains) != 1 {
		t.Fatalf("DNS routing: %+v, %v", tr, err)
	}
	path, gap := tr.Crossings[0].Paths[0], tr.UnlocatedDomains[0]
	if path.Domain != name || !path.DomainResolved || !path.Original.Dst.Contains(server) || path.Original.Dst.Contains(elsewhere) ||
		gap.Domain != name || gap.Addresses.Contains(server) || !gap.Addresses.Contains(elsewhere) {
		t.Fatalf("path %s %s, gap %+v", path.Domain, path.Original.Dst, gap)
	}
	fs := access.Flows(tr, nil, []traffic.AddressSet{req.Src}, nil, req.Service)
	if len(fs) != 1 || fs[0].Dst != name || fs[0].Status != access.FlowIndeterminate || len(fs[0].Hops) != 1 {
		t.Fatalf("named flow %+v", fs)
	}
	req.Resolved[name] = []netip.Addr{server}
	tr, err = inv.Locate(req)
	if err != nil || len(tr.UnlocatedDomains) != 0 {
		t.Fatalf("single reachable answer: %+v, %v", tr.UnlocatedDomains, err)
	}
}

// threeZoneBridge is a transparent firewall with three layer-2 zones: the
// peer of the protected zone is not unique, so only zone bindings locate
// the far end.
func threeZoneBridge(t *testing.T) *firemon.Firewall {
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
			{Name: "x24", Zone: "l2-trust"}, {Name: "x25", Zone: "l2-untrust"}, {Name: "x26", Zone: "l2-dmz"},
			{Name: "MGT0", Zone: "mgt", VirtualRouter: "mgt-vr", Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.203/24")}},
		},
		Rules: []firemon.SecurityRuleSpec{
			{ID: "1", Action: firemon.ActionPermit, From: []string{"l2-trust"}, To: []string{"l2-dmz"}},
		},
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return fw
}

func TestInventory_ZoneBindingsLocateTheFarEnd(t *testing.T) {
	t.Parallel()
	pfx := func(s ...string) []netip.Prefix {
		out := make([]netip.Prefix, len(s))
		for i, x := range s {
			out[i] = netip.MustParsePrefix(x)
		}
		return out
	}
	members := []inventory.Member{{Name: "fw1", Firewall: threeZoneBridge(t), DeclaredRole: inventory.RoleActive}}
	zones := []inventory.ZoneBinding{
		{Firewall: "fw1", Zone: "l2-trust", Networks: pfx("10.50.0.0/16"), Protected: true},
		{Firewall: "fw1", Zone: "l2-dmz", Networks: pfx("10.99.0.0/16")},
		{Firewall: "fw1", Zone: "l2-untrust", Networks: pfx("0.0.0.0/0")},
	}
	inv, err := inventory.New(members, inventory.Options{Now: func() time.Time { return now }, Zones: zones})
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		dst, want, verdict string
	}{
		{"10.99.1.1", "fw1(l2-trust>l2-dmz)", "allowed"},
		{"203.0.113.208", "fw1(l2-trust>l2-untrust)", "denied"},
	} {
		tr, err := inv.Locate(request("10.50.1.1", tt.dst, "tcp/443"))
		if err != nil {
			t.Fatal(err)
		}
		if got := names(tr); len(got) != 1 || got[0] != tt.want || tr.Verdict.String() != tt.verdict {
			t.Errorf("to %s: %v %s, want %s %s", tt.dst, got, tr.Verdict, tt.want, tt.verdict)
		}
	}
	// An unprotected binding does not make the firewall own the address.
	tr, err := inv.Locate(request("10.99.1.1", "203.0.113.208", "tcp/443"))
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Crossings) != 0 || tr.Excluded.Src.IsEmpty() {
		t.Errorf("neither end protected: %v excluded %+v", names(tr), tr.Excluded)
	}
}

// Two parts crossing one firewall are designed as one change: numbered on,
// objects created once, and the whole change applies to the firewall.
func TestInventory_PlanAggregatesAFirewall(t *testing.T) {
	t.Parallel()
	fw := bridge(t)
	inv, err := inventory.New([]inventory.Member{{Name: "fw1", Firewall: fw, DeclaredRole: inventory.RoleActive}}, inventory.Options{
		Now: func() time.Time { return now },
		Zones: []inventory.ZoneBinding{
			{Firewall: "fw1", Zone: "l2-trust", Networks: []netip.Prefix{netip.MustParsePrefix("10.50.0.0/16")}, Protected: true},
			{Firewall: "fw1", Zone: "l2-untrust", Networks: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := request("10.50.1.1,203.0.113.209", "203.0.113.208,10.50.2.2", "tcp/443")
	plans, err := inv.Plan(design.Intent{Src: req.Src, Dst: req.Dst, Service: req.Service})
	if err != nil {
		t.Fatal(err)
	}
	if len(plans) != 1 || len(plans[0].Parts) != 2 {
		t.Fatalf("one plan for the firewall's two parts: %+v", plans)
	}
	ids, names := map[string]bool{}, map[string]bool{}
	for _, c := range plans[0].Plan.Changes {
		if add, ok := c.(design.AddRule); ok {
			if ids[add.Rule.ID] || names[add.Rule.Name] {
				t.Fatalf("rule %s %s repeated: %v", add.Rule.ID, add.Rule.Name, plans[0].Plan.Changes)
			}
			ids[add.Rule.ID], names[add.Rule.Name] = true, true
		}
	}
	if len(ids) != 2 {
		t.Fatalf("a rule per direction: %v", plans[0].Plan.Changes)
	}
	cfg := fw.Config()
	if err := design.Apply(cfg, plans[0].Plan.Changes); err != nil {
		t.Fatalf("the change applies as one: %v", err)
	}
}

// Equal-length declarations share protection only for their intersection.
func TestInventory_SharedProtection(t *testing.T) {
	t.Parallel()
	bind := func(fw, n string) inventory.ZoneBinding {
		return inventory.ZoneBinding{Firewall: fw, Zone: "l2-trust", Networks: []netip.Prefix{netip.MustParsePrefix(n)}, Protected: true}
	}
	members := []inventory.Member{{Name: "a", Firewall: bridge(t)}, {Name: "b", Firewall: bridge(t)}}
	inv, err := inventory.New(members, inventory.Options{Now: func() time.Time { return now }, Zones: []inventory.ZoneBinding{bind("a", "10.40.0.0/16"), bind("b", "10.50.0.0/16"), bind("b", "10.99.0.0/24"), bind("a", "10.99.0.0/24")}})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := inv.Locate(request("10.40.1.1,10.50.1.1", "203.0.113.208", "tcp/443"))
	if err != nil || len(tr.Ambiguous)+len(tr.SharedProtection) != 0 {
		t.Fatalf("different networks: %+v %v", tr, err)
	}
	tr, err = inv.Locate(request("10.99.0.5", "203.0.113.208", "tcp/443"))
	if err != nil || len(tr.Ambiguous) != 0 || len(tr.SharedProtection) != 1 || tr.SharedProtection[0] != "10.99.0.5" {
		t.Fatalf("shared network: %+v %v", tr, err)
	}
}

func TestNew_RejectsBindingForUnknownFirewall(t *testing.T) {
	t.Parallel()
	opts := []inventory.Options{
		{Zones: []inventory.ZoneBinding{{Firewall: "fw1", VirtualRouter: "trust-vr", Zone: "trust"}}},
		{Protections: []inventory.Protection{{Firewall: "fw1", VirtualRouter: "trust-vr"}}},
	}
	for _, o := range opts {
		if _, err := inventory.New(nil, o); err == nil {
			t.Errorf("err = %v, want unknown firewall", err)
		}
	}
}

func TestLocate_EqualRankBindingsKeepCleanRemainder(t *testing.T) {
	t.Parallel()
	members := []inventory.Member{{Name: "bridge", Firewall: threeZoneBridge(t)}}
	prefixes := func(s string) []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix(s)} }
	a := inventory.ZoneBinding{Firewall: "bridge", Zone: "l2-untrust", Networks: prefixes("192.0.2.0/24"), Exclude: prefixes("192.0.2.0/25")}
	b := inventory.ZoneBinding{Firewall: "bridge", Zone: "l2-dmz", Networks: prefixes("192.0.2.0/24")}
	trust := inventory.ZoneBinding{Firewall: "bridge", Zone: "l2-trust", Protected: true, Networks: prefixes("10.0.0.0/24")}
	for _, zones := range [][]inventory.ZoneBinding{{a, b, trust}, {trust, b, a}} {
		inv, err := inventory.New(members, inventory.Options{Zones: zones})
		if err != nil {
			t.Fatal(err)
		}
		req := request("10.0.0.6", "192.0.2.6,192.0.2.135", "tcp/443")
		tr, err := inv.Locate(req)
		if err != nil || len(tr.Crossings) != 1 || tr.Verdict != query.VerdictIndeterminate {
			t.Fatalf("%v %+v", err, tr)
		}
		c := tr.Crossings[0]
		if len(c.ZoneConflicts) != 1 || c.ZoneConflicts[0].OtherBoundZone == "" || c.ZoneConflicts[0].Space.Dst.String() != "192.0.2.135" ||
			len(c.Crossed) != 1 || c.Crossed[0].Dst.String() != "192.0.2.6" || c.Paths[0].Verdict != query.VerdictAllowed {
			t.Fatalf("order-dependent or overbroad conflict: %+v", c)
		}
	}
}

func TestLocate_VirtualRouterOwnership(t *testing.T) {
	t.Parallel()
	cfg := firewall(t, []link{{"a", "red-in", "10.0.0.1/24"}, {"b", "red-out", "192.0.2.1/24"}, {"c", "blue-in", "10.0.0.1/24"}, {"d", "blue-out", "192.0.2.1/24"}}, nil,
		firemon.SecurityRuleSpec{ID: "red", From: []string{"red-in"}, To: []string{"red-out"}, Action: firemon.ActionPermit}).Config()
	cfg.Semantics.DefaultVirtualRouter = "red"
	cfg.VirtualRouters = []firemon.VirtualRouter{{Name: "red"}, {Name: "blue"}}
	for i := range cfg.Interfaces {
		cfg.Interfaces[i].VirtualRouter = []string{"red", "red", "blue", "blue"}[i]
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var bindings []inventory.ZoneBinding
	for _, vr := range []string{"red", "blue"} {
		bindings = append(bindings, inventory.ZoneBinding{Firewall: "fw", VirtualRouter: vr, Zone: vr + "-in", Protected: true, Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}})
	}
	inv, err := inventory.New([]inventory.Member{{Name: "fw", Firewall: fw}}, inventory.Options{Zones: bindings})
	if err != nil {
		t.Fatal(err)
	}
	unknown := request("10.0.0.100", "192.0.2.90", "tcp/443")
	unknown.VirtualRouter = "typo"
	if _, err := inv.Locate(unknown); err == nil {
		t.Fatal("unknown source VR was accepted")
	}
	for _, tc := range []struct {
		vr      string
		verdict query.Verdict
	}{{"red", query.VerdictAllowed}, {"blue", query.VerdictDenied}, {"", query.VerdictIndeterminate}} {
		req := request("10.0.0.100", "192.0.2.90", "tcp/443")
		req.VirtualRouter = tc.vr
		tr, err := inv.Locate(req)
		if err != nil || tr.Verdict != tc.verdict || len(tr.Crossings) != 1 {
			t.Fatalf("VR %q: %+v %v", tc.vr, tr, err)
		}
		c := tr.Crossings[0]
		if tc.vr == "" {
			if len(c.Crossed) > 0 || len(c.ZoneConflicts) == 0 || c.ZoneConflicts[0].OtherVirtualRouter == "" {
				t.Fatalf("missing VR conflict: %+v", c)
			}
		} else if len(c.Paths) != 1 || c.Paths[0].VirtualRouter != tc.vr || c.Paths[0].From != tc.vr+"-in" {
			t.Fatalf("VR scope: %+v", c.Paths)
		}
	}
}

func TestLocate_UnknownZoneNeverEstablishesIntrazonePermit(t *testing.T) {
	t.Parallel()
	fw := firewall(t, []link{{"in", "inside", "192.0.2.1/24"}}, nil)
	req := request("10.0.0.1", "198.51.100.1", "tcp/443")
	req.FromZone, req.ToZone = "typo", "typo"
	inv, err := inventory.New([]inventory.Member{{Name: "fw", Firewall: fw}}, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	for _, strict := range []bool{false, true} {
		req.Strict = strict
		q, err := query.New(fw, query.Options{}).Query(req)
		if err != nil || q.Verdict != query.VerdictIndeterminate || len(q.UnknownZones) != 1 {
			t.Fatalf("query: %+v, %v", q, err)
		}
		tr, err := inv.Locate(req)
		if err != nil || tr.Verdict != query.VerdictIndeterminate || len(tr.Crossings) != 1 || len(tr.Crossings[0].Crossed) != 0 || !tr.Crossings[0].ZoneConflicts[0].UnknownZone {
			t.Fatalf("inventory: %+v, %v", tr, err)
		}
	}
}

func TestUnresolvedBridgePolicyChecksUseDeclaredExit(t *testing.T) {
	t.Parallel()
	inv, err := inventory.New([]inventory.Member{{Name: "bridge", Firewall: threeZoneBridge(t)}}, inventory.Options{Zones: []inventory.ZoneBinding{
		{Firewall: "bridge", Zone: "l2-trust", Protected: true, Networks: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}},
		{Firewall: "bridge", Zone: "l2-dmz", Networks: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	req := request("10.0.0.9", "192.0.2.1", "tcp/9091").ForDestinationDomain("app.example", traffic.AddressSet{})
	trace, err := inv.Locate(req)
	if err != nil || len(trace.ZoneGaps) != 1 || len(trace.Crossings) != 0 || trace.Verdict != query.VerdictIndeterminate {
		t.Fatalf("unexpected trace %+v, %v", trace, err)
	}
	checks, err := inv.BridgePolicyChecks(trace.ZoneGaps[0], req)
	if err != nil || len(checks) != 1 || len(checks[0].Paths) != 1 {
		t.Fatalf("checks %+v, %v", checks, err)
	}
	p := checks[0].Paths[0]
	if p.From != "l2-trust" || p.To != "l2-dmz" || p.Domain != "app.example" || p.Verdict != query.VerdictAllowed || p.Decisions[0].Rule.ID() != "1" {
		t.Fatalf("unexpected conditional policy %+v", p)
	}
}

func TestLocate_ExcludePeersBothDirections(t *testing.T) {
	t.Parallel()
	prefix := func(s string) []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix(s)} }
	inside := inventory.ZoneBinding{Firewall: "inside", Zone: "l2-trust", Protected: true, Networks: prefix("10.0.0.0/16")}
	edge := inside
	edge.Firewall = "edge"
	edge.Networks = prefix("10.0.1.0/24")
	edge.ExcludePeers = prefix("192.0.2.0/24")
	zones := []inventory.ZoneBinding{inside, edge}
	for _, name := range []string{"inside", "edge"} {
		zones = append(zones, inventory.ZoneBinding{Firewall: name, Zone: "l2-untrust", Networks: prefix("0.0.0.0/0")})
	}
	inv, err := inventory.New([]inventory.Member{{Name: "inside", Firewall: bridge(t)}, {Name: "edge", Firewall: bridge(t)}}, inventory.Options{Zones: zones})
	if err != nil {
		t.Fatal(err)
	}
	for _, reverse := range []bool{false, true} {
		src, dst := "10.0.1.5", "192.0.2.5,203.0.113.5"
		if reverse {
			src, dst = dst, src
		}
		tr, err := inv.Locate(request(src, dst, "tcp/22"))
		if err != nil || len(tr.Crossings) != 2 {
			t.Fatalf("crossings: %+v, %v", tr, err)
		}
		for _, c := range tr.Crossings {
			if len(c.Parts) != 1 {
				t.Fatalf("%s parts: %+v", c.Cluster, c.Parts)
			}
			peer := c.Parts[0].Dst
			if reverse {
				peer = c.Parts[0].Src
			}
			want := "192.0.2.5"
			if c.Cluster == "edge" {
				want = "203.0.113.5"
			}
			if peer.String() != want {
				t.Errorf("%s peer = %s, want %s", c.Cluster, peer, want)
			}
		}
	}
}

func TestLocate_ExternalZoneExcludesPrivatePeers(t *testing.T) {
	t.Parallel()
	prefix := func(s string) []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix(s)} }
	inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: bridge(t)}}, inventory.Options{Zones: []inventory.ZoneBinding{
		{Firewall: "edge", Zone: "l2-trust", Protected: true, Networks: prefix("10.250.0.0/16")},
		{Firewall: "edge", Zone: "l2-untrust", Networks: prefix("0.0.0.0/0"), Exclude: prefix("10.0.0.0/8")},
		{Firewall: "edge", Zone: "l2-untrust", Networks: prefix("10.20.30.0/24")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	const local = "10.250.1.5"
	const peers = "10.21.0.5,10.20.30.5,203.0.113.5"
	for _, reverse := range []bool{false, true} {
		src, dst := local, peers
		if reverse {
			src, dst = dst, src
		}
		tr, err := inv.Locate(request(src, dst, "tcp/22"))
		if err != nil || len(tr.Crossings) != 1 || len(tr.ZoneGaps) != 0 {
			t.Fatalf("trace %+v: %v", tr, err)
		}
		var got traffic.AddressSet
		for _, p := range tr.Crossings[0].Parts {
			if reverse {
				got = got.Union(p.Src)
			} else {
				got = got.Union(p.Dst)
			}
		}
		want := request(local, "10.20.30.5,203.0.113.5", "tcp/22").Dst
		if !got.Equal(want) {
			t.Fatalf("assigned peers %s, want %s", got, want)
		}
	}
}

func TestLocate_ExternalExclusionScopedToProtectedZone(t *testing.T) {
	t.Parallel()
	fw := firewall(t, []link{{"eth1", "office", "10.1.0.1/24"}, {"eth2", "dmz", "10.2.0.1/24"}}, []route{{"10.0.0.0/8", "10.1.0.254"}})
	prefix := func(s string) []netip.Prefix { return []netip.Prefix{netip.MustParsePrefix(s)} }
	inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: fw}}, inventory.Options{Zones: []inventory.ZoneBinding{
		{Firewall: "edge", Zone: "office", Protected: true, Networks: prefix("10.1.0.0/24")},
		{Firewall: "edge", Zone: "dmz", Protected: true, Networks: prefix("10.2.0.0/24")},
		{Firewall: "edge", Networks: prefix("0.0.0.0/0"), Exclude: prefix("10.0.0.0/8"), ForProtectedZone: "office"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, reverse := range []bool{false, true} {
		src, dst := "10.3.0.5", "10.1.0.5,10.2.0.5"
		if reverse {
			src, dst = dst, src
		}
		tr, err := inv.Locate(request(src, dst, "tcp/3306"))
		if err != nil || len(tr.Crossings) != 1 {
			t.Fatalf("crossings: %v, %v", names(tr), err)
		}
		c := tr.Crossings[0]
		if len(c.Parts) != 1 {
			t.Fatalf("assigned %+v", c.Parts)
		}
		local := c.Parts[0].Dst
		if reverse {
			local = c.Parts[0].Src
		}
		if local.String() != "10.2.0.5" {
			t.Fatalf("assigned %s", local)
		}
	}
}
