package access_test

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"slices"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func requestItems(t *testing.T, items ...string) []traffic.AddressSet {
	t.Helper()
	var sets []traffic.AddressSet
	for _, item := range items {
		s, err := traffic.ParseAddressSet(item)
		if err != nil {
			t.Fatal(err)
		}
		sets = append(sets, s)
	}
	return sets
}

func TestMatchedRequestsFollowFirstMatchAndKeepInputPairs(t *testing.T) {
	t.Parallel()
	fw := site(rule("302", firemon.ActionPermit, "lan", "wan", "10.1.0.10/32", "", "https"), rule("344", firemon.ActionDeny, "lan", "wan", "", ""), rule("341", firemon.ActionDeny, "wan", "lan", "", ""))
	inv, err := inventory.New([]inventory.Member{{Name: "fw", Firewall: fw}}, inventory.Options{Protections: []inventory.Protection{{Firewall: "fw", Zone: "lan", Networks: []netip.Prefix{prefix("10.1.0.0/16")}}}})
	if err != nil {
		t.Fatal(err)
	}
	src := requestItems(t, "10.1.0.10", "10.1.0.20", "198.51.100.2")
	dst := requestItems(t, "10.1.0.20", "198.51.100.2", "203.0.113.10")
	svc := traffic.PortService(traffic.ProtocolTCP, traffic.Port(443))
	tr, err := inv.Locate(query.Request{Src: traffic.UnionAll(src...), Dst: traffic.UnionAll(dst...), Service: svc})
	if err != nil {
		t.Fatal(err)
	}
	fws := map[string]*firemon.Firewall{"fw": fw}
	r := access.Build(nil, tr, fws, nil)
	for _, page := range []int{0, 2} {
		got := r.WithFlowMatrix(tr, fws, src, dst, svc, page)
		if len(got.Flows) != 7 {
			t.Fatalf("got %d visible client pairs", len(got.Flows))
		}
		want := map[string][]string{"302": {"10.1.0.10 -> 198.51.100.2 tcp/443", "10.1.0.10 -> 203.0.113.10 tcp/443"}, "344": {"10.1.0.20 -> 198.51.100.2 tcp/443", "10.1.0.20 -> 203.0.113.10 tcp/443"}, "341": {"198.51.100.2 -> 10.1.0.20 tcp/443"}}
		for _, rd := range got.Firewalls[0].Rules {
			b, err := json.Marshal(rd)
			if err != nil {
				t.Fatal(err)
			}
			var wire struct {
				Matched []access.Scope `json:"matched_requests"`
			}
			if err := json.Unmarshal(b, &wire); err != nil {
				t.Fatal(err)
			}
			var pairs []string
			for _, m := range wire.Matched {
				pairs = append(pairs, m.Src+" -> "+m.Dst+" "+m.Service)
			}
			if !slices.Equal(pairs, want[rd.RuleID]) {
				t.Errorf("page %d rule %s got %v want %v", page, rd.RuleID, pairs, want[rd.RuleID])
			}
			delete(want, rd.RuleID)
		}
		if len(want) != 0 {
			t.Fatalf("missing rule definitions %v", want)
		}
	}
}

func requestSpace(t *testing.T, src, dst, svc string) traffic.Space {
	t.Helper()
	service, err := traffic.ParseServiceSet(svc)
	if err != nil {
		t.Fatal(err)
	}
	return traffic.Space{Src: requestItems(t, src)[0], Dst: requestItems(t, dst)[0], Service: service}
}

func TestMatchedRequestBeforeTwoTranslations(t *testing.T) {
	t.Parallel()
	fw := site(rule("inside-web", firemon.ActionPermit, "wan", "lan", "", ""))
	web, _ := fw.Rule("inside-web")
	client := requestSpace(t, "198.51.100.1,198.51.100.3", "203.0.113.12", "tcp/443")
	incoming := requestSpace(t, "192.0.2.10", "203.0.113.12", "tcp/443")
	policy := requestSpace(t, "192.0.2.10", "10.1.0.8", "tcp/8443")
	path := query.Path{From: "wan", To: "lan", Original: incoming, Policy: policy, Translated: policy, Verdict: query.VerdictAllowed,
		Decisions: []query.Decision{{Rule: web, Outcome: query.OutcomePermit, Space: traffic.NewRegion(policy)}}}
	tr := inventory.Trace{Crossings: []inventory.Crossing{{Cluster: "core", Firewall: "core", Paths: []query.Path{path},
		Upstream: []inventory.Upstream{{Cluster: "edge", Translation: query.Translation{Original: client, Translated: incoming}}}}}}
	fws := map[string]*firemon.Firewall{"core": fw}
	r := access.Build(nil, tr, fws, nil).WithFlowMatrix(tr, fws, requestItems(t, "198.51.100.1", "198.51.100.2", "198.51.100.3"), []traffic.AddressSet{client.Dst}, client.Service, 0)
	got := r.Firewalls[0].Rules[0].MatchedRequests
	if len(got) != 2 || got[0].Src != "198.51.100.1" || got[1].Src != "198.51.100.3" {
		t.Fatalf("source preimages %+v", got)
	}
	for _, s := range got {
		if s.Dst != "203.0.113.12" || s.Service != "tcp/443" {
			t.Errorf("internal tuple leaked: %+v", s)
		}
	}
}

func TestMatchedRequestPreservesCorrelatedWidePieces(t *testing.T) {
	t.Parallel()
	fw := site(rule("allow", firemon.ActionPermit, "lan", "wan", "", ""))
	permit, _ := fw.Rule("allow")
	var srcs, dsts []traffic.AddressSet
	for i := 1; i <= 9; i++ {
		srcs = append(srcs, requestItems(t, fmt.Sprintf("10.1.0.%d", i))...)
		dsts = append(dsts, requestItems(t, fmt.Sprintf("198.51.100.%d", i))...)
	}
	all := requestSpace(t, "10.1.0.1-10.1.0.9", "198.51.100.1-198.51.100.9", "tcp/80,tcp/443")
	left := requestSpace(t, "10.1.0.1-10.1.0.4", "198.51.100.5-198.51.100.9", "tcp/80")
	right := requestSpace(t, "10.1.0.5-10.1.0.9", "198.51.100.1-198.51.100.4", "tcp/443")
	policy := traffic.NewRegion(left, right)
	p := query.Path{From: "lan", To: "wan", Original: all, Policy: all, Verdict: query.VerdictPartial, Decisions: []query.Decision{{Rule: permit, Outcome: query.OutcomePermit, Space: policy}, {Outcome: query.OutcomeDefault, Space: traffic.NewRegion(all).SubtractRegion(policy)}}}
	tr := inventory.Trace{Crossings: []inventory.Crossing{{Cluster: "fw", Firewall: "fw", Paths: []query.Path{p}}}}
	fws := map[string]*firemon.Firewall{"fw": fw}
	for _, page := range []int{0, 1, 2, 3} {
		r := access.Build(nil, tr, fws, nil).WithFlowMatrix(tr, fws, srcs, dsts, all.Service, page)
		got := r.Firewalls[0].Rules[0].MatchedRequests
		if !r.FlowMatrix.Aggregated || len(got) != 2 {
			t.Fatalf("page %d: %+v", page, got)
		}
		var seen traffic.Region
		for _, m := range got {
			seen = seen.Add(requestSpace(t, m.Src, m.Dst, m.Service))
		}
		if !seen.SubtractRegion(policy).IsEmpty() || !policy.SubtractRegion(seen).IsEmpty() {
			t.Fatalf("reported %s, want %s", seen, policy)
		}
	}
}

func TestOnlyEstablishedRuleIdentitiesReceiveRequestEvidence(t *testing.T) {
	t.Parallel()
	fw := site(rule("possible", firemon.ActionDeny, "lan", "wan", "", ""), rule("otherwise", firemon.ActionPermit, "lan", "wan", "", ""))
	may, _ := fw.Rule("possible")
	fallback, _ := fw.Rule("otherwise")
	a := requestSpace(t, "10.1.0.1", "198.51.100.1", "tcp/443")
	p := query.Path{From: "lan", To: "wan", Original: a, Policy: a, Verdict: query.VerdictIndeterminate,
		Decisions: []query.Decision{{Rule: fallback, Possible: []*firemon.SecurityRule{may}, Outcome: query.OutcomeUnknown, FallbackOutcome: query.OutcomePermit, Space: traffic.NewRegion(a)}}}
	tr := inventory.Trace{Crossings: []inventory.Crossing{{Cluster: "fw", Firewall: "fw", Paths: []query.Path{p}}}}
	fws := map[string]*firemon.Firewall{"fw": fw}
	r := access.Build(nil, tr, fws, nil).WithFlowMatrix(tr, fws, []traffic.AddressSet{a.Src}, []traffic.AddressSet{a.Dst}, a.Service, 0)
	if len(r.Firewalls[0].Rules) != 2 {
		t.Fatal("expected possible and fallback rule definitions")
	}
	for _, d := range r.Firewalls[0].Rules {
		if len(d.MatchedRequests) > 0 {
			t.Errorf("%s falsely credited %+v", d.RuleID, d.MatchedRequests)
		}
	}
}

func TestNamedMatchKeepsApplicationAndDNSIdentity(t *testing.T) {
	t.Parallel()
	fw := site(rule("named", firemon.ActionPermit, "lan", "wan", "", ""))
	rule, _ := fw.Rule("named")
	s := requestSpace(t, "10.1.0.7", "198.51.100.20", "tcp/443")
	p := query.Path{From: "lan", To: "wan", Original: s, Policy: s, Domain: "api.example.test", DomainResolved: true, Application: "ssl", Verdict: query.VerdictAllowed,
		Decisions: []query.Decision{{Rule: rule, Outcome: query.OutcomePermit, Space: traffic.NewRegion(s)}}}
	tr := inventory.Trace{Domains: []inventory.DomainTarget{{Name: p.Domain, Addresses: s.Dst}}, Crossings: []inventory.Crossing{{Cluster: "fw", Firewall: "fw", Paths: []query.Path{p}}}}
	fws := map[string]*firemon.Firewall{"fw": fw}
	r := access.Build(nil, tr, fws, nil).WithFlowMatrix(tr, fws, []traffic.AddressSet{s.Src}, nil, traffic.AnyService(), 0)
	got := r.Firewalls[0].Rules[0].MatchedRequests
	if len(got) != 1 || got[0].Src != "10.1.0.7" || got[0].Dst != "198.51.100.20" || got[0].Domain != "api.example.test" || got[0].Service != "tcp/443" || !slices.Equal(got[0].Applications, []string{"ssl"}) {
		t.Fatalf("lost target qualifiers %+v", got)
	}
}

func TestChangeAnchorKeepsOnlyItsConfiguredDefinition(t *testing.T) {
	t.Parallel()
	fw := site(rule("deny", firemon.ActionDeny, "lan", "wan", "10.1.0.9/32", "198.51.100.20/32", "https"))
	inv, err := inventory.New([]inventory.Member{{Name: "fw", Firewall: fw}}, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	s := requestSpace(t, "10.1.0.9", "198.51.100.20", "tcp/443")
	tr, err := inv.Locate(query.Request{Src: s.Src, Dst: s.Dst, Service: s.Service})
	if err != nil {
		t.Fatal(err)
	}
	plans, err := inv.PlanTrace(tr, design.Intent{Src: s.Src, Dst: s.Dst, Service: s.Service, Name: "ticket", Override: true})
	if err != nil {
		t.Fatal(err)
	}
	fws := map[string]*firemon.Firewall{"fw": fw}
	r := access.Build(nil, tr, fws, plans).WithFlowMatrix(tr, fws, []traffic.AddressSet{s.Src}, []traffic.AddressSet{s.Dst}, s.Service, 0)
	f := r.Firewalls[0]
	if len(f.Rules) != 1 || len(f.Rules[0].MatchedRequests) != 1 || len(f.Planned) != 1 || f.Planned[0].Anchor == nil || f.Planned[0].Anchor.RuleID != "deny" {
		t.Fatalf("missing baseline hit or insertion anchor: rules %d, planned %+v", len(f.Rules), f.Planned)
	}
	if len(f.Planned[0].Rule.MatchedRequests) != 0 || len(f.Planned[0].Anchor.MatchedRequests) != 0 {
		t.Fatal("proposal/anchor inherited current hit evidence")
	}
}
