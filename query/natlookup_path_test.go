package query_test

import (
	"net/netip"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func TestNATLookupUsesTheForwardingDecision(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal)
	cfg.Semantics.NATOrder = firemon.NATOrderSingle
	cfg.Zones = append(cfg.Zones, firemon.Zone{Name: "backup"})
	cfg.Interfaces = append(cfg.Interfaces, firemon.Interface{Name: "e3", Zone: "backup", VirtualRouter: "vr", Addresses: []netip.Prefix{prefix("198.51.100.1/24")}})
	cfg.PolicyRoutes = []firemon.PolicyRoute{{Policy: "branch", ID: "divert", Source: []firemon.AddressRef{inline("10.0.0.26/32")}, Interface: "e3"}}
	cfg.PolicyBindings = []firemon.PolicyBinding{{Policy: "branch", Zone: "trust"}}
	for i, zone := range []string{"untrust", "backup", "backup"} {
		cfg.NATRules = append(cfg.NATRules, firemon.NATRuleSpec{
			ID: []string{"ordinary", "alternate", "later"}[i], Precedence: i + 1, From: []string{"trust"}, To: []string{zone},
			TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeInterface},
		})
	}
	e := engine(t, cfg)
	for _, tc := range []struct{ ip, rule, address string }{
		{"10.0.0.26", "alternate", "198.51.100.1"}, {"10.0.0.25", "ordinary", "203.0.113.2"},
	} {
		r := req(t, tc.ip, "192.0.2.9", "tcp/443")
		res, err := e.Query(r)
		if err != nil || len(res.Paths) != 1 || len(res.Paths[0].SourceNAT) != 1 {
			t.Fatalf("%s: %v, %v", tc.ip, res, err)
		}
		hit := res.Paths[0].SourceNAT[0]
		if hit.Rule.Spec().ID != tc.rule || hit.Translated.String() != tc.address {
			t.Errorf("%s: search selected %s %s on %s", tc.ip, hit.Rule.Spec().ID, hit.Translated, res.Paths[0].Egress)
		}
		found := 0
		for _, u := range e.NATLookupIn(r.Src, r.Service, query.NATLookupOptions{Destination: r.Dst}) {
			for _, m := range u.FirstMatches {
				found++
				if u.RuleID != tc.rule || m.Address.String() != tc.address || !m.Before.Dst.Equal(r.Dst) {
					t.Errorf("%s: unexpected first match %s %+v", tc.ip, u.RuleID, m)
				}
			}
		}
		if found != 1 {
			t.Errorf("%s: got %d first matches", tc.ip, found)
		}
	}
	// Restrict the policy route to one destination. A bare host lookup
	// now has two real exits, with disjoint destination scopes.
	cfg.PolicyRoutes[0].Destination = []firemon.AddressRef{inline("192.0.2.0/24")}
	e = engine(t, cfg)
	seen := map[string]traffic.AddressSet{}
	for _, u := range e.NATLookup(addrs(t, "10.0.0.26"), traffic.ServiceSet{}) {
		for _, m := range u.FirstMatches {
			seen[u.RuleID] = seen[u.RuleID].Union(m.Before.Dst)
		}
	}
	// Destinations connected to e3 also leave by that interface.
	if len(seen) != 2 || !seen["alternate"].Equal(addrs(t, "192.0.2.0/24,198.51.100.0/24")) || seen["ordinary"].Overlaps(seen["alternate"]) {
		t.Fatalf("wrong split by destination: %v", seen)
	}
	for _, u := range e.NATLookupIn(addrs(t, "203.0.113.2"), traffic.ServiceSet{}, query.NATLookupOptions{Source: addrs(t, "10.0.0.26"), Destination: addrs(t, "192.0.2.9")}) {
		if u.Role == query.NATRolePool && len(u.FirstMatches) > 0 {
			t.Fatalf("reverse lookup attributed traffic to the wrong interface: %+v", u)
		}
	}
}

func TestNATLookupWithIncompleteForwarding(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal)
	cfg.Diagnostics = []firemon.Diagnostic{{Impact: firemon.DiagnosticForwarding, Reason: "unknown forwarding rule"}}
	for i, id := range []string{"first", "next"} {
		cfg.NATRules = append(cfg.NATRules, firemon.NATRuleSpec{
			ID: id, Precedence: i + 1, From: []string{"trust"}, To: []string{"untrust"},
			TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeInterface},
		})
	}
	r := req(t, "10.0.0.26", "192.0.2.9", "tcp/443")
	uses := engine(t, cfg).NATLookupIn(r.Src, r.Service, query.NATLookupOptions{Destination: r.Dst})
	if len(uses) != 2 {
		t.Fatalf("got %d uses, want both configured rules", len(uses))
	}
	for _, u := range uses {
		if u.State != query.NATStatePossible || u.ConfirmedMatch || len(u.Review) == 0 || u.ShadowedBy != "" {
			t.Errorf("rule %s: state=%s, shadowed by %q, review=%v", u.RuleID, u.State, u.ShadowedBy, u.Review)
		}
	}
}

func TestNATLookupTwiceNATReportsBothTranslatedEndpoints(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal)
	cfg.Semantics.NATOrder = firemon.NATOrderSingle
	cfg.NATRules = []firemon.NATRuleSpec{{
		ID: "publish", Destination: []firemon.AddressRef{inline("198.51.100.80/32")}, Services: []string{"http"},
		TranslatedDestination: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{inline("172.16.0.10/32")}, Port: 8080},
		TranslatedSource:      firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{inline("172.16.0.1/32")}, PortTranslation: true},
	}}
	e := engine(t, cfg)
	req := req(t, "192.0.2.9", "198.51.100.80", "tcp/80")
	req.Service = traffic.NewService(traffic.ProtocolTCP, traffic.Port(12345), traffic.Port(80))
	want := traffic.Space{Src: addrs(t, "172.16.0.1"), Dst: addrs(t, "172.16.0.10"), Service: svc(t, "tcp/8080")}
	result, err := e.Query(req)
	if err != nil || len(result.Paths) != 1 || len(result.Paths[0].Translations()) != 1 {
		t.Fatalf("twice NAT path: %v, %v", result, err)
	}
	tr := result.Paths[0].Translations()[0]
	session := want
	session.Service = traffic.NewService(traffic.ProtocolTCP, traffic.Port(54321), traffic.Port(8080))
	if !tr.Forward(req.Space()).Equal(want) || !tr.Before(session).Equal(req.Space()) {
		t.Fatalf("PAT tuple projection: %s, reverse: %s", tr.Forward(req.Space()), tr.Before(session))
	}
	for _, ip := range []traffic.AddressSet{req.Src, req.Dst} {
		n := 0
		for _, use := range e.NATLookupIn(ip, req.Service, query.NATLookupOptions{Source: req.Src, Destination: req.Dst}) {
			for _, match := range use.FirstMatches {
				n++
				if use.RuleID != "publish" || !use.RewritesSource || !use.RewritesDestination || !match.Before.Equal(req.Space()) ||
					!match.SourcePortDynamic || !match.After.Equal(want) || !match.ServiceAfter.Equal(want.Service) {
					t.Errorf("lookup %s rule %s translated %s to %s, expected %s", ip, use.RuleID, match.Before, match.After, want)
				}
			}
		}
		if n == 0 {
			t.Fatalf("no certified match for %s", ip)
		}
	}
}
