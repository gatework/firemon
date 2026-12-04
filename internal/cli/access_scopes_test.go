package cli

import (
	"net/netip"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/report"
	"github.com/gatework/firemon/traffic"
)

func TestMixedPhysicalScopes(t *testing.T) {
	t.Parallel()
	p, err := bootstrap.Lookup(firemon.VendorHillstone, time.UTC, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &firemon.Config{Vendor: firemon.VendorHillstone, Semantics: firemon.Semantics{DefaultVirtualRouter: "vr", InterzoneAction: firemon.ActionDeny, IntrazoneAction: firemon.ActionPermit},
		VirtualRouters: []firemon.VirtualRouter{{Name: "vr"}},
		Zones:          []firemon.Zone{{Name: "inside"}, {Name: "outside"}},
		Interfaces:     []firemon.Interface{{Name: "e1", VirtualRouter: "vr", Zone: "inside", Addresses: []netip.Prefix{netip.MustParsePrefix("10.1.0.1/24")}}, {Name: "e2", VirtualRouter: "vr", Zone: "outside", Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}}},
		Routes:         []firemon.Route{{VirtualRouter: "vr", Destination: netip.MustParsePrefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("192.0.2.2")}},
		Rules: []firemon.SecurityRule{{ID: "10", From: []string{"inside"}, To: []string{"outside"}, Source: []firemon.AddressRef{firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr("10.1.0.10")))}, Action: firemon.ActionPermit},
			{ID: "341", From: []string{"outside"}, To: []string{"inside"}, Action: firemon.ActionDeny},
			{ID: "344", From: []string{"inside"}, To: []string{"outside"}, Action: firemon.ActionDeny}}}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: fw, Naming: p.Naming, Capabilities: p.Capabilities}}, inventory.Options{Protections: []inventory.Protection{{Firewall: "edge", Zone: "inside", Networks: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")}}}})
	if err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	o := &options{}
	a, err := o.answer(cmd, checkFlags{src: "10.1.0.10,10.1.0.20,198.51.100.1", dst: "10.1.0.20,198.51.100.1,203.0.113.1", service: "tcp/8080", plan: true}, inv, map[string]bootstrap.Platform{"edge": p}, map[string]*firemon.Firewall{"edge": fw}, intake.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !a.rep.NeedsReview || len(a.rep.Firewalls) != 1 || len(a.rep.Firewalls[0].Scripts) != 1 {
		t.Fatalf("review=%t firewalls=%d scripts missing for independent flows", a.rep.NeedsReview, len(a.rep.Firewalls))
	}
	if len(a.plans) != 1 || !a.plans[0].Plan.Ready() {
		t.Fatal("no verified device plan")
	}
	adds := 0
	for _, ch := range a.plans[0].Plan.Changes {
		if _, ok := ch.(design.AddRule); ok {
			adds++
		}
	}
	if adds != 2 {
		t.Fatalf("got %d access rules, want 2", adds)
	}
	if len(a.rep.PendingScopes) != 1 || a.rep.PendingScopes[0].Src != "198.51.100.1" || a.rep.PendingScopes[0].Dst != "203.0.113.1" || a.rep.PendingScopes[0].Service != "tcp/8080" {
		t.Fatalf("incorrect outstanding packets: %+v", a.rep.PendingScopes)
	}
	expected := traffic.Region{}
	for _, pair := range [][2]string{{"10.1.0.20", "198.51.100.1"}, {"10.1.0.20", "203.0.113.1"}, {"198.51.100.1", "10.1.0.20"}} {
		src, _ := traffic.ParseAddressSet(pair[0])
		dst, _ := traffic.ParseAddressSet(pair[1])
		svc, _ := traffic.ParseServiceSet("tcp/8080")
		expected = expected.Add(traffic.Space{Src: src, Dst: dst, Service: svc})
	}
	after, err := a.plans[0].Plan.ApplyTo(fw)
	if err != nil {
		t.Fatal(err)
	}
	var changed, reported traffic.Region
	for _, r := range a.rep.Firewalls[0].Planned {
		rule, found := after.Rule(r.Rule.Rule)
		if !found {
			t.Fatal("planned rule not found on replay")
		}
		changed = changed.Add(rule.Match())
	}
	for _, scope := range a.rep.Firewalls[0].ChangeScopes {
		src, _ := traffic.ParseAddressSet(scope.Src)
		dst, _ := traffic.ParseAddressSet(scope.Dst)
		svc, _ := traffic.ParseServiceSet(scope.Service)
		reported = reported.Add(traffic.Space{Src: src, Dst: dst, Service: svc})
	}
	for _, r := range []traffic.Region{reported, changed} {
		if !expected.SubtractRegion(r).IsEmpty() || !r.SubtractRegion(expected).IsEmpty() {
			t.Fatalf("got %s, want %s", r, expected)
		}
	}
	// The only uncovered item here is the non-flow X→X; both real flows
	// have fully verified changes and no outstanding placement question.
	b, err := o.answer(cmd, checkFlags{src: "10.1.0.20,198.51.100.1", dst: "10.1.0.20,198.51.100.1", service: "tcp/8080", plan: true}, inv, map[string]bootstrap.Platform{"edge": p}, map[string]*firemon.Firewall{"edge": fw}, intake.Options{})
	if err != nil || b.rep.NeedsReview || len(b.rep.PendingScopes) > 0 || len(b.rep.Flows) != 2 {
		t.Fatalf("identical endpoint introduced a coverage gap: %+v %v", b.rep.ReviewReason, err)
	}
}

// Many-to-one upstream NAT can deliver two different clients to identical
// device-local ACL tuples. A pending client must veto a change to that tuple.
func TestScopeDeliveryRejectsSharedNATArrival(t *testing.T) {
	t.Parallel()
	cfg := &firemon.Config{Vendor: firemon.VendorPaloAlto, Semantics: firemon.Semantics{InterzoneAction: firemon.ActionDeny}, Zones: []firemon.Zone{{Name: "in"}, {Name: "out"}}}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	src, _ := traffic.ParseAddressSet("192.0.2.1")
	dst, _ := traffic.ParseAddressSet("203.0.113.2")
	service, _ := traffic.ParseServiceSet("tcp/3030")
	req := query.Request{Src: src, Dst: dst, Service: service, FromZone: "in", ToZone: "out"}
	inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: fw}}, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := inv.Locate(req)
	if err != nil {
		t.Fatal(err)
	}
	intent := design.Intent{Src: src, Dst: dst, Service: service, FromZone: "in", ToZone: "out"}
	plans, err := inv.PlanTrace(tr, intent)
	if err != nil || len(plans) != 1 || !plans[0].Plan.Ready() {
		t.Fatalf("translated candidate %v %v", plans, err)
	}
	translated := req.Space()
	pending := accessSlice{request: req, space: translated, trace: tr, reason: "下游网关不明"}
	pending.space.Src, _ = traffic.ParseAddressSet("10.0.0.2")
	settled := accessSlice{request: req, space: translated, trace: tr, plans: plans}
	settled.space.Src, _ = traffic.ParseAddressSet("10.0.0.1")
	d, err := scopePlans(t.Context(), inv, []accessSlice{settled, pending}, intent, true)
	if err != nil || len(d.plans) != 0 || len(d.pending) != 2 {
		t.Fatalf("indistinguishable arrivals yielded %d plans and %d pending scopes: %v", len(d.plans), len(d.pending), err)
	}
	// The other candidate can also lose its local path entirely to a
	// zone-binding conflict. Its observed packet still owns the exclusion.
	conflict := pending
	conflict.trace = inventory.Trace{Crossings: []inventory.Crossing{{Cluster: "edge", ZoneConflicts: []inventory.ZoneConflict{{Space: translated, BoundZone: "out", RouteZone: "other"}}}}}
	guarded, err := scopePlans(t.Context(), inv, []accessSlice{settled, conflict}, intent, true)
	if err != nil || len(guarded.plans) != 0 {
		t.Fatalf("zone conflict opened through an indistinguishable packet: %v, %v", guarded.plans, err)
	}

	// Failing to isolate a proposed change does not change a known
	// current denial on the shared rule.
	req.DstDomains = nil
	pending.space.Src = req.Src
	visible := report.Report{}.WithFlowMatrix(tr, map[string]*firemon.Firewall{"edge": fw}, []traffic.AddressSet{req.Src}, []traffic.AddressSet{req.Dst}, req.Service, 1)
	if len(visible.Flows) != 1 || visible.Flows[0].Status != report.FlowNeedChange {
		t.Fatal("fixture did not locate a deny")
	}
	r := searchReport{Report: visible}
	d.pendingSlices = []accessSlice{pending}
	applyScopeDisposition(&r, d)
	if r.Flows[0].Status != report.FlowNeedChange || r.FlowMatrix.Items[0].Status != report.FlowNeedChange {
		t.Fatal("withheld change hid a current denial")
	}
}

// HTTPS must traverse a downstream device that has no egress route. HTTP
// takes the ordinary default route, so its upstream denial can be repaired.
func TestMixedUnroutedHopWithholdsOnlyItsService(t *testing.T) {
	t.Parallel()
	p, err := bootstrap.Lookup(firemon.VendorPaloAlto, time.UTC, nil)
	if err != nil {
		t.Fatal(err)
	}
	iface := func(name, addr string) firemon.Interface {
		return firemon.Interface{Name: name, Zone: name, VirtualRouter: "vr", Addresses: []netip.Prefix{netip.MustParsePrefix(addr)}}
	}
	base := func(interfaces ...firemon.Interface) *firemon.Config {
		c := &firemon.Config{Vendor: firemon.VendorPaloAlto, Semantics: firemon.Semantics{DefaultVirtualRouter: "vr", InterzoneAction: firemon.ActionDeny, IntrazoneAction: firemon.ActionPermit}, VirtualRouters: []firemon.VirtualRouter{{Name: "vr"}}, Interfaces: interfaces}
		for _, i := range interfaces {
			c.Zones = append(c.Zones, firemon.Zone{Name: i.Zone})
		}
		return c
	}
	edge := base(iface("lan", "10.1.0.1/24"), iface("wan", "198.51.100.1/30"), iface("inspect", "192.0.2.1/30"))
	edge.Routes = []firemon.Route{{VirtualRouter: "vr", Destination: netip.MustParsePrefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("198.51.100.2")}}
	edge.Services = []firemon.Service{{Name: "https", Entries: []firemon.ServiceEntry{firemon.PortEntry(6, traffic.Port(443))}}}
	edge.PolicyBindings = []firemon.PolicyBinding{{Policy: "selected", Interface: "lan"}}
	edge.PolicyRoutes = []firemon.PolicyRoute{{ID: "inspect-https", Policy: "selected", Interface: "inspect", NextHop: netip.MustParseAddr("192.0.2.2"), Services: []string{"https"}}}
	configs := map[string]*firemon.Config{"edge": edge, "transit": base(iface("inside", "192.0.2.2/30"))}
	var members []inventory.Member
	fws, platforms := map[string]*firemon.Firewall{}, map[string]bootstrap.Platform{}
	for _, name := range []string{"edge", "transit"} {
		fw, err := firemon.Compile(configs[name])
		if err != nil {
			t.Fatal(err)
		}
		members = append(members, inventory.Member{Name: name, Firewall: fw, Naming: p.Naming, Capabilities: p.Capabilities})
		fws[name], platforms[name] = fw, p
	}
	inv, err := inventory.New(members, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	for _, designTicket := range []bool{false, true} {
		a, err := new(options).answer(cmd, checkFlags{src: "10.1.0.8", dst: "203.0.113.9", service: "tcp/80,tcp/443", plan: designTicket}, inv, platforms, fws, intake.Options{})
		if err != nil {
			t.Fatal(err)
		}
		if !a.rep.NeedsReview || len(a.rep.PendingScopes) != 1 || a.rep.PendingScopes[0].Service != "tcp/443" {
			t.Fatalf("design %v pending %+v", designTicket, a.rep.PendingScopes)
		}
		for _, f := range a.rep.Firewalls {
			if !designTicket || f.Cluster != "edge" {
				if f.Plan.Ready() || len(f.Scripts) != 0 {
					t.Fatalf("unsafe scripts on %s", f.Cluster)
				}
				continue
			}
			if !f.Plan.Ready() || len(f.ChangeScopes) != 1 || f.ChangeScopes[0].Service != "tcp/80" {
				t.Fatalf("incorrect upstream plan %+v", f.ChangeScopes)
			}
			after, err := f.Plan.ApplyTo(fws["edge"])
			if err != nil {
				t.Fatal(err)
			}
			for _, id := range f.Planned {
				rule, ok := after.Rule(id.Rule.Rule)
				tls, _ := traffic.ParseServiceSet("tcp/443")
				if !ok || rule.Match().Service.Overlaps(tls) {
					t.Fatalf("unroutable TLS permitted by %s", id.Rule.Rule)
				}
			}
		}
	}
}
