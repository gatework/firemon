package access_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

var now = time.Date(2026, 11, 18, 10, 0, 0, 0, time.UTC)

func prefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func inline(s string) []firemon.AddressRef {
	return []firemon.AddressRef{firemon.InlineAddress(firemon.PrefixEntry(prefix(s)))}
}

func site(rules ...firemon.SecurityRuleSpec) *firemon.Firewall {
	cfg := &firemon.Config{
		Vendor:         firemon.VendorPaloAlto,
		Semantics:      firemon.Semantics{InterzoneAction: firemon.ActionDeny, IntrazoneAction: firemon.ActionPermit, DefaultVirtualRouter: "vr"},
		VirtualRouters: []firemon.VirtualRouter{{Name: "vr"}},
		Zones:          []firemon.Zone{{Name: "lan"}, {Name: "wan"}},
		Interfaces: []firemon.Interface{
			{Name: "e0", Zone: "wan", VirtualRouter: "vr", Addresses: []netip.Prefix{prefix("203.0.113.2/30")}},
			{Name: "e1", Zone: "lan", VirtualRouter: "vr", Addresses: []netip.Prefix{prefix("10.1.0.1/16")}},
		},
		Routes: []firemon.Route{{VirtualRouter: "vr", Destination: prefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("203.0.113.1")}},
		Services: []firemon.Service{
			{Name: "https", Entries: []firemon.ServiceEntry{firemon.PortEntry(traffic.ProtocolTCP, traffic.Port(443))}},
			{Name: "ssh", Entries: []firemon.ServiceEntry{firemon.PortEntry(traffic.ProtocolTCP, traffic.Port(22))}},
		},
		Rules: rules,
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		panic(err)
	}
	return fw
}

func build(t *testing.T, fw *firemon.Firewall, src, dst, svc string, withPlan bool) access.Assessment {
	t.Helper()
	inv, err := inventory.New([]inventory.Member{{Name: "fw", Firewall: fw}}, inventory.Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	s, _ := traffic.ParseAddressSet(src)
	d, _ := traffic.ParseAddressSet(dst)
	v, _ := traffic.ParseServiceSet(svc)
	tr, err := inv.Locate(query.Request{Src: s, Dst: d, Service: v})
	if err != nil {
		t.Fatal(err)
	}
	var plans []inventory.ClusterPlan
	if withPlan {
		if plans, err = inv.Plan(design.Intent{Src: s, Dst: d, Service: v, Name: "req"}); err != nil {
			t.Fatal(err)
		}
	}
	return access.Build(nil, tr, map[string]*firemon.Firewall{"fw": fw}, plans)
}

func rule(id string, action firemon.Action, from, to string, src, dst string, services ...string) firemon.SecurityRuleSpec {
	r := firemon.SecurityRuleSpec{ID: id, Name: id, Action: action, Services: services}
	if from != "" {
		r.From, r.To = []string{from}, []string{to}
	}
	if src != "" {
		r.Source = inline(src)
	}
	if dst != "" {
		r.Destination = inline(dst)
	}
	return r
}

func TestBuild_Statuses(t *testing.T) {
	t.Parallel()
	p, d := firemon.ActionPermit, firemon.ActionDeny
	tests := []struct {
		name string
		fw   *firemon.Firewall
		want access.Status
	}{
		{"full match", site(rule("web", p, "lan", "wan", "10.1.0.0/16", "", "https")), access.StatusFullMatch},
		{"partial match", site(rule("web", p, "lan", "wan", "10.1.0.0/24", "", "https")), access.StatusPartialMatch},
		{"need new", site(), access.StatusNeedNew},
		{"blocked", site(rule("no", d, "lan", "wan", "10.1.0.0/16", "203.0.113.208/32")), access.StatusBlocked},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			r := build(t, tt.fw, "10.1.0.0/23", "203.0.113.208", "tcp/443", false)
			if len(r.Firewalls) != 1 || r.Firewalls[0].Status != tt.want || r.Status != tt.want {
				t.Fatalf("got %+v", r.Firewalls)
			}
		})
	}
}

func TestNativeRuleNamedDefaultKeepsItsPolicyEvidence(t *testing.T) {
	t.Parallel()
	fw := site(rule("(default)", firemon.ActionPermit, "lan", "wan", "", "", "https"))
	rep := build(t, fw, "10.1.0.2", "198.51.100.1", "tcp/443", false)
	if len(rep.Firewalls) != 1 {
		t.Fatalf("member assessments %d", len(rep.Firewalls))
	}
	f := rep.Firewalls[0]
	if len(f.Rules) != 1 || f.Rules[0].RuleID != "(default)" || f.Rules[0].RuleNumber != 1 {
		t.Fatalf("native rule evidence lost: %+v", f.Rules)
	}
}

func TestConditionalFallbacksRetainRuleIdentityAndTraffic(t *testing.T) {
	t.Parallel()
	conditional := func(id string, action firemon.Action) firemon.SecurityRuleSpec {
		r := rule(id, action, "", "", "", "")
		r.Conditions = []firemon.Condition{firemon.Criterion(firemon.ConditionUser, "user ops", "ops")}
		return r
	}
	fw := site(conditional("possible-deny", firemon.ActionDeny), conditional("possible-permit", firemon.ActionPermit),
		rule("(default)", firemon.ActionPermit, "", "", "", "192.0.2.10/32"))
	engine := query.New(fw, query.Options{})
	crossing := inventory.Crossing{Cluster: "edge"}
	want := make(map[string]access.RuleDecision)
	for _, tc := range []struct {
		dst, to  string
		decision access.RuleDecision
	}{
		{"192.0.2.10/32", "wan", access.RuleDecision{RuleID: "(default)", RuleNumber: 3, Outcome: query.OutcomePermit}},
		{"192.0.2.11/32", "lan", access.RuleDecision{Outcome: query.OutcomePermit}},
		{"192.0.2.12/32", "wan", access.RuleDecision{Outcome: query.OutcomeDefault}},
	} {
		req := query.Request{Src: traffic.NewAddressSet(prefix("10.1.0.9/32")), Dst: traffic.NewAddressSet(prefix(tc.dst)),
			Service: traffic.AnyService(), Strict: true, FromZone: "lan", ToZone: tc.to}
		res, err := engine.Query(req)
		if err != nil {
			t.Fatal(err)
		}
		crossing.Paths = append(crossing.Paths, res.Paths...)
		want[req.Src.String()+" -> "+req.Dst.String()+" "+req.Service.String()] = tc.decision
	}
	r := access.Build(nil, inventory.Trace{Crossings: []inventory.Crossing{crossing}}, map[string]*firemon.Firewall{"edge": fw}, nil)
	fallbacks := r.Firewalls[0].Otherwise
	if len(fallbacks) != len(want) {
		t.Fatalf("fallbacks merged across zones or native rules: %+v", fallbacks)
	}
	for _, h := range fallbacks {
		d, ok := want[h.Traffic]
		if !ok || h.Final != d.Outcome || h.RuleNumber != d.RuleNumber || h.HasRule() != (d.RuleID != "") {
			t.Fatalf("fallback %+v, want traffic-specific decision %+v", h, d)
		}
		delete(want, h.Traffic)
	}
}

func TestNonWebURLRuleRecordsApplicationPremise(t *testing.T) {
	t.Parallel()
	deny := rule("news", firemon.ActionDeny, "", "", "", "")
	deny.Conditions = []firemon.Condition{firemon.Criterion(firemon.ConditionURLCategory, "category news", "news")}
	cfg := site(deny, rule("rest", firemon.ActionPermit, "", "", "", "")).Config()
	cfg.Applications = firemon.ServiceBook{"ssh": {firemon.PortEntry(traffic.ProtocolTCP, traffic.Port(22))}}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := build(t, fw, "10.1.0.9", "192.0.2.10", "tcp/22", false)
	if r.Verdict != query.VerdictAllowed || len(r.Premises) != 1 || !slices.Equal(r.Premises[0].Kinds, []string{access.PremiseApplication}) ||
		len(r.Premises[0].Applications) != 1 || r.Premises[0].Service != "tcp/22" {
		t.Fatalf("non-web match: %s %+v", r.Verdict, r.Premises)
	}
}

func TestDomainPremiseOmitsSuppliedSelectors(t *testing.T) {
	t.Parallel()
	deny := rule("restricted", firemon.ActionDeny, "", "", "", "192.0.2.10/32")
	deny.Destination = append(deny.Destination, firemon.InlineAddress(firemon.FQDNEntry("cdn.example")))
	deny.Conditions = []firemon.Condition{
		firemon.Criterion(firemon.ConditionUser, "user ops", "ops"),
		firemon.Criterion(firemon.ConditionURLCategory, "category news", "news"),
	}
	fw := site(deny, rule("rest", firemon.ActionPermit, "", "", "", ""))
	res, err := query.New(fw, query.Options{}).Query(query.Request{
		Src: traffic.NewAddressSet(prefix("10.1.0.9/32")), Dst: traffic.NewAddressSet(prefix("192.0.2.10/31")),
		Service: traffic.PortService(traffic.ProtocolTCP, traffic.Port(443)), Users: []string{"ops"}, URLCategories: []string{"news"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, got := access.ObservedAccess("fw", res)
	if len(got) != 1 || !slices.Equal(got[0].Kinds, []string{access.PremiseDomain}) || !slices.Equal(got[0].Criteria, []string{"cdn.example"}) {
		t.Fatalf("domain premise: %+v", got)
	}
}

func TestPremiseKeepsNativeIdentifiersWithCommas(t *testing.T) {
	t.Parallel()
	permit := rule("ops", firemon.ActionPermit, "", "", "", "")
	permit.Conditions = []firemon.Condition{firemon.Criterion(firemon.ConditionUser, "user ops", "ops")}
	fw := site(permit,
		rule("web,alternate", firemon.ActionDeny, "", "", "", "192.0.2.10/32"),
		rule("alternate", firemon.ActionDeny, "", "", "", "192.0.2.11/32"))
	r := build(t, fw, "10.1.0.9", "192.0.2.8/30", "tcp/443", false)
	rows, truncated, err := access.Explain(t.Context(), r.Trace, nil)
	if err != nil || truncated || len(rows) != 3 {
		t.Fatalf("rows: %+v %v", rows, err)
	}
	for _, row := range rows {
		want := map[string]string{"web,alternate": "192.0.2.10", "alternate": "192.0.2.11", "": "192.0.2.8"}
		if len(row.Premises) != 1 || row.Premises[0].RuleID != "ops" || !strings.Contains(row.Traffic, want[row.FirstMatch.RuleID]) || row.Member != "fw" || row.From != "lan" || row.To != "wan" {
			t.Errorf("lost rule binding: %+v", row)
		}
	}
	i := slices.IndexFunc(r.Premises, func(p access.Premise) bool { return p.RuleID == "ops" })
	if i < 0 {
		t.Fatal("missing user premise")
	}
	got := r.Premises[i].Decisions
	want := []access.RuleDecision{
		{RuleID: "web,alternate", RuleNumber: 2, Outcome: query.OutcomeDeny},
		{RuleID: "alternate", RuleNumber: 3, Outcome: query.OutcomeDeny},
		{Outcome: query.OutcomeDefault},
	}
	if len(got) != len(want) {
		t.Fatalf("decisions %+v", got)
	}
	for _, d := range want {
		if !slices.Contains(got, d) {
			t.Fatalf("missing %+v among %+v", d, got)
		}
	}
}

func TestBuild_CandidatesRankSafeExtensionsFirst(t *testing.T) {
	t.Parallel()
	p := firemon.ActionPermit
	fw := site(
		rule("broad", p, "", "", "10.1.0.0/16", "", "ssh"),                         // zone any, other service
		rule("exact", p, "lan", "wan", "10.1.0.5/32", "203.0.113.208/32", "https"), // lacks only sources
		rule("wide", p, "lan", "wan", "10.1.0.6/32", "", "https"),                  // destination any: wider than the request
	)
	r := build(t, fw, "10.1.0.7", "203.0.113.208", "tcp/443", true)
	f := r.Firewalls[0]
	if f.Status != access.StatusNeedNew || len(f.Candidates) == 0 {
		t.Fatalf("firewall %+v", f)
	}
	best := f.Candidates[0]
	if best.RuleID != "exact" || !best.Extendable || !best.Recommended || best.Covers != 2 {
		t.Fatalf("best candidate %+v (all %+v)", best, f.Candidates)
	}
	for _, c := range f.Candidates[1:] {
		if c.Extendable {
			t.Errorf("candidate %s should carry a reason: %+v", c.RuleID, c)
		}
	}
}

func TestApplicationPremisesKeepMemberAndServiceProvenance(t *testing.T) {
	t.Parallel()
	deny := rule("limited", firemon.ActionDeny, "", "", "", "")
	deny.Conditions = []firemon.Condition{firemon.ApplicationCondition("different")}
	cfg := site(deny, rule("rest", firemon.ActionPermit, "", "", "", "")).Config()
	entry := func(port uint16) []firemon.ServiceEntry {
		return []firemon.ServiceEntry{firemon.PortEntry(traffic.ProtocolTCP, traffic.Port(port))}
	}
	var trace inventory.Trace
	fws := make(map[string]*firemon.Firewall)
	for _, member := range []string{"edge", "core"} {
		cfg.Applications = firemon.ServiceBook{member + "-shell": entry(22), member + "-tls": entry(443)}
		fw, err := firemon.Compile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		fws[member] = fw
		service, err := traffic.ParseServiceSet("tcp/22,tcp/443,tcp/9999")
		if err != nil {
			t.Fatal(err)
		}
		q := query.Request{Src: traffic.NewAddressSet(prefix("10.1.0.9/32")), Dst: traffic.NewAddressSet(prefix("192.0.2.10/32")),
			Service: service}
		res, err := query.New(fw, query.Options{}).Query(q)
		if err != nil {
			t.Fatal(err)
		}
		trace.Crossings = append(trace.Crossings, inventory.Crossing{Cluster: member, Firewall: member + "-active", Paths: res.Paths})
	}
	report := access.Build(nil, trace, fws, nil)
	if len(report.Premises) != 6 {
		t.Fatalf("expected separate port families and unidentified traffic on each firewall, got %+v", report.Premises)
	}
	for _, p := range report.Premises {
		want := map[string]string{"tcp/22": "-SHELL", "tcp/443": "-TLS", "tcp/9999": ""}
		suffix, ok := want[p.Service]
		if !ok || p.Member != p.Cluster+"-active" || fws[p.Cluster] == nil || p.AppUnidentified != (suffix == "") {
			t.Fatalf("incorrect provenance: %+v", p)
		}
		if suffix == "" && len(p.Applications) != 0 || suffix != "" && !slices.Equal(p.Applications, []string{strings.ToUpper(p.Cluster) + suffix}) {
			t.Fatalf("wrong family: %+v", p)
		}
	}
}

func TestPremiseOnlyReportsInactiveSchedule(t *testing.T) {
	t.Parallel()
	block := rule("block", firemon.ActionDeny, "", "", "", "")
	block.Window = firemon.TimeWindow{Start: now.Add(-time.Hour), End: now.Add(time.Hour)}
	block.Conditions = []firemon.Condition{firemon.Criterion(firemon.ConditionUser, "user ops", "ops")}
	cfg := site(block, rule("fallback", firemon.ActionPermit, "", "", "", "")).Config()
	a := batchAnalyzer(t, cfg)
	q := query.Request{Src: traffic.NewAddressSet(prefix("10.1.0.9/32")), Dst: traffic.NewAddressSet(prefix("192.0.2.10/32")),
		Service: traffic.PortService(traffic.ProtocolTCP, traffic.Port(443)), At: now}
	check := func(want query.Verdict, kinds ...string) {
		t.Helper()
		got, err := a.Evaluate(t.Context(), q)
		if err != nil || got.Verdict != want || (len(kinds) == 0 && len(got.Premises) != 0) ||
			(len(kinds) > 0 && (len(got.Premises) != 1 || !slices.Equal(got.Premises[0].Kinds, kinds))) {
			t.Fatalf("query at %s users=%v: %v, premises %+v, err %v", q.At, q.Users, got.Verdict, got.Premises, err)
		}
	}
	check(query.VerdictAllowed, access.PremiseUser)
	q.Users = []string{"ops"}
	check(query.VerdictDenied)
	q.At = now.Add(-2 * time.Hour)
	check(query.VerdictAllowed, access.PremiseSchedule)
	q.Users = nil
	check(query.VerdictAllowed, access.PremiseUser, access.PremiseSchedule)
	q.At = now.Add(2 * time.Hour)
	check(query.VerdictAllowed)
}

func TestExplainBudgetAndCancellation(t *testing.T) {
	t.Parallel()
	r := build(t, site(rule("allow", firemon.ActionPermit, "", "", "", "")), "10.1.0.9", "192.0.2.10", "tcp/443", false)
	p := &r.Trace.Crossings[0].Paths[0]
	p.Decisions = slices.Repeat(p.Decisions, 65)
	rows, truncated, err := access.Explain(t.Context(), r.Trace, nil)
	if err != nil || !truncated || len(rows) != 64 || rows[0].FirstMatch.RuleID != "allow" {
		t.Fatalf("truncated=%v, rows=%d, err=%v", truncated, len(rows), err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := access.Explain(ctx, r.Trace, nil); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
