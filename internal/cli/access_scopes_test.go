package cli

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/traffic"
)

func TestMixedPhysicalScopes(t *testing.T) {
	t.Parallel()
	p, err := bootstrap.Lookup(firemon.VendorHillstone, time.UTC, nil)
	if err != nil {
		t.Fatal(err)
	}
	cfg := accessScopeConfig()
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
	a, err := o.answer(cmd, checkFlags{src: "10.1.0.10,10.1.0.20,198.51.100.1", dst: "10.1.0.20,198.51.100.1,203.0.113.1", service: "tcp/8080", plan: true, overrideDeny: true}, inv, map[string]bootstrap.Platform{"edge": p}, map[string]*firemon.Firewall{"edge": fw}, intake.Options{})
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
		rule, found := after.Rule(r.Rule.RuleID)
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
	b, err := o.answer(cmd, checkFlags{src: "10.1.0.20,198.51.100.1", dst: "10.1.0.20,198.51.100.1", service: "tcp/8080", plan: true, overrideDeny: true}, inv, map[string]bootstrap.Platform{"edge": p}, map[string]*firemon.Firewall{"edge": fw}, intake.Options{})
	if err != nil || b.rep.NeedsReview || len(b.rep.PendingScopes) > 0 || len(b.rep.Flows) != 2 {
		t.Fatalf("identical endpoint introduced a coverage gap: %+v %v", b.rep.ReviewReason, err)
	}
}

func accessScopeConfig() *firemon.Config {
	return &firemon.Config{Vendor: firemon.VendorHillstone, Semantics: firemon.Semantics{DefaultVirtualRouter: "vr", InterzoneAction: firemon.ActionDeny, IntrazoneAction: firemon.ActionPermit},
		VirtualRouters: []firemon.VirtualRouter{{Name: "vr"}},
		Zones:          []firemon.Zone{{Name: "inside"}, {Name: "outside"}},
		Interfaces:     []firemon.Interface{{Name: "e1", VirtualRouter: "vr", Zone: "inside", Addresses: []netip.Prefix{netip.MustParsePrefix("10.1.0.1/24")}}, {Name: "e2", VirtualRouter: "vr", Zone: "outside", Addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")}}},
		Routes:         []firemon.Route{{VirtualRouter: "vr", Destination: netip.MustParsePrefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("192.0.2.2")}},
		Rules: []firemon.SecurityRuleSpec{{ID: "10", From: []string{"inside"}, To: []string{"outside"}, Source: []firemon.AddressRef{firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr("10.1.0.10")))}, Action: firemon.ActionPermit},
			{ID: "341", From: []string{"outside"}, To: []string{"inside"}, Action: firemon.ActionDeny},
			{ID: "344", From: []string{"inside"}, To: []string{"outside"}, Action: firemon.ActionDeny}}}
}

func TestSharedProtectionPlansOnlyDeniedCrossings(t *testing.T) {
	t.Parallel()
	p, err := bootstrap.Lookup(firemon.VendorHillstone, time.UTC, nil)
	if err != nil {
		t.Fatal(err)
	}
	var members []inventory.Member
	var protections []inventory.Protection
	fws := map[string]*firemon.Firewall{}
	platforms := map[string]bootstrap.Platform{}
	for _, name := range []string{"deny-edge", "permit-edge"} {
		cfg := accessScopeConfig()
		if name == "permit-edge" {
			cfg.Rules[2].Action = firemon.ActionPermit
		}
		fw, err := firemon.Compile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		fws[name], platforms[name] = fw, p
		members = append(members, inventory.Member{Name: name, Firewall: fw, Naming: p.Naming, Capabilities: p.Capabilities})
		protections = append(protections, inventory.Protection{Firewall: name, Zone: "inside", Networks: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")}})
	}
	inv, err := inventory.New(members, inventory.Options{Protections: protections})
	if err != nil {
		t.Fatal(err)
	}
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	flags := checkFlags{src: "10.1.0.20", dst: "203.0.113.1", service: "22,112", plan: true, overrideDeny: true}
	a, err := (&options{}).answer(cmd, flags, inv, platforms, fws, intake.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if a.rep.NeedsReview || a.rep.Disposition != "verified_change" || len(a.rep.PendingScopes) != 0 || len(a.rep.Firewalls) != 2 {
		t.Fatalf("unexpected delivery: %s, %d plans, %d devices", a.rep.ReviewReason, len(a.plans), len(a.rep.Firewalls))
	}
	for _, f := range a.rep.Firewalls {
		if f.EvaluatedMember.Name == "deny-edge" {
			if !f.Plan.Ready() || len(f.Scripts) != 1 || !strings.Contains(strings.Join(f.Scripts[0].Commands, "\n"), "before 344") || len(f.Scripts[0].Rollback) == 0 || len(f.ChangeScopes) == 0 {
				t.Fatalf("missing verified change on %s", f.EvaluatedMember.Name)
			}
		} else if !access.VerifiedMemberPlan(f.Plan) || len(f.Scripts) != 0 {
			t.Fatal("permit device should already satisfy the request")
		}
	}
	// Replay only the exported changes and repeat the same fleet query.
	for i := range members {
		for _, cp := range a.plans {
			if cp.Firewall != members[i].Name || !cp.Plan.Ready() {
				continue
			}
			after, err := cp.Plan.ApplyTo(members[i].Firewall)
			if err != nil {
				t.Fatal(err)
			}
			members[i].Firewall, fws[cp.Firewall] = after, after
		}
	}
	after, err := inventory.New(members, inventory.Options{Protections: protections})
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := (&options{}).answer(cmd, flags, after, platforms, fws, intake.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if replayed.rep.Disposition != "no_change" || len(replayed.rep.Firewalls) != 2 || len(replayed.rep.Flows) != 1 || replayed.rep.Flows[0].Status != access.FlowAllowed {
		t.Fatalf("after replay: %s, flows %+v", replayed.rep.Disposition, replayed.rep.Flows)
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
				rule, ok := after.Rule(id.Rule.RuleID)
				tls, _ := traffic.ParseServiceSet("tcp/443")
				if !ok || rule.Match().Service.Overlaps(tls) {
					t.Fatalf("unroutable TLS permitted by %s", id.Rule.RuleID)
				}
			}
		}
	}
}
