package query_test

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

var at = time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)

func prefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func addrs(t *testing.T, s string) traffic.AddressSet {
	t.Helper()
	a, err := traffic.ParseAddressSet(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func svc(t *testing.T, s string) traffic.ServiceSet {
	t.Helper()
	v, err := traffic.ParseServiceSet(s)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func inline(s string) firemon.AddressRef {
	return firemon.InlineAddress(firemon.PrefixEntry(prefix(s)))
}

// lab is a three-zone firewall: trust 10.0.0.0/8, dmz 172.16.0.0/24,
// untrust default route.
func lab(stage firemon.AddressStage, rules ...firemon.SecurityRuleSpec) *firemon.Config {
	return &firemon.Config{
		Vendor: firemon.VendorHillstone,
		Semantics: firemon.Semantics{
			PolicyDestination: stage, IntrazoneAction: firemon.ActionPermit, InterzoneAction: firemon.ActionDeny,
			DefaultVirtualRouter: "vr",
		},
		VirtualRouters: []firemon.VirtualRouter{{Name: "vr"}},
		Zones:          []firemon.Zone{{Name: "trust"}, {Name: "dmz"}, {Name: "untrust"}},
		Interfaces: []firemon.Interface{
			{Name: "e0", Zone: "untrust", VirtualRouter: "vr", Addresses: []netip.Prefix{prefix("203.0.113.2/30")}},
			{Name: "e1", Zone: "trust", VirtualRouter: "vr", Addresses: []netip.Prefix{prefix("10.0.0.1/24")}},
			{Name: "e2", Zone: "dmz", VirtualRouter: "vr", Addresses: []netip.Prefix{prefix("172.16.0.1/24")}},
		},
		Routes: []firemon.Route{
			{VirtualRouter: "vr", Destination: prefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("203.0.113.1")},
			{VirtualRouter: "vr", Destination: prefix("10.0.0.0/8"), NextHop: netip.MustParseAddr("10.0.0.254")},
		},
		Addresses: []firemon.Address{{Name: "cdn", Entries: []firemon.AddressEntry{firemon.FQDNEntry("cdn.example.com")}}},
		Services: []firemon.Service{
			{Name: "https", Entries: []firemon.ServiceEntry{firemon.PortEntry(traffic.ProtocolTCP, traffic.Port(443))}},
			{Name: "http", Entries: []firemon.ServiceEntry{firemon.PortEntry(traffic.ProtocolTCP, traffic.Port(80))}},
		},
		Schedules: []firemon.Schedule{{Name: "nights", Recurrences: []firemon.Recurrence{{Start: 20 * time.Hour, End: 6 * time.Hour}}}},
		Rules:     rules,
	}
}

func engine(t *testing.T, cfg *firemon.Config) *query.Engine {
	t.Helper()
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return query.New(fw, query.Options{Now: func() time.Time { return at }})
}

func permit(id string, from, to string, src, dst string, services ...string) firemon.SecurityRuleSpec {
	r := firemon.SecurityRuleSpec{ID: id, Action: firemon.ActionPermit, Services: services}
	if from != "" {
		r.From = []string{from}
	}
	if to != "" {
		r.To = []string{to}
	}
	if src != "" {
		r.Source = []firemon.AddressRef{inline(src)}
	}
	if dst != "" {
		r.Destination = []firemon.AddressRef{inline(dst)}
	}
	return r
}

func deny(id string, from, to string, src, dst string, services ...string) firemon.SecurityRuleSpec {
	r := permit(id, from, to, src, dst, services...)
	r.Action = firemon.ActionDeny
	return r
}

func TestEngine_Query(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		cfg      *firemon.Config
		src, dst string
		service  string
		want     query.Verdict
		paths    int
		strict   bool
	}{
		{
			name: "permit covers request",
			cfg:  lab(firemon.AddressStageOriginal, permit("1", "trust", "dmz", "10.0.0.0/8", "172.16.0.10/32", "https")),
			src:  "10.0.0.0/24", dst: "172.16.0.10", service: "tcp/443", want: query.VerdictAllowed, paths: 1,
		},
		{
			name: "earlier deny shadows part of a permit",
			cfg: lab(firemon.AddressStageOriginal,
				deny("1", "", "", "10.0.0.5/32", ""),
				permit("2", "trust", "dmz", "10.0.0.0/8", "172.16.0.10/32", "https")),
			src: "10.0.0.0/24", dst: "172.16.0.10", service: "tcp/443", want: query.VerdictPartial, paths: 1,
		},
		{
			name: "no rule falls to interzone default",
			cfg:  lab(firemon.AddressStageOriginal),
			src:  "10.0.0.9", dst: "172.16.0.10", service: "tcp/22", want: query.VerdictDenied, paths: 1,
		},
		{
			name: "intrazone default permits",
			cfg:  lab(firemon.AddressStageOriginal),
			src:  "10.0.0.9", dst: "10.1.0.1", service: "tcp/22", want: query.VerdictAllowed, paths: 1,
		},
		{
			name: "zone pair mismatch does not match",
			cfg:  lab(firemon.AddressStageOriginal, permit("1", "dmz", "trust", "", "", "https")),
			src:  "10.0.0.9", dst: "172.16.0.10", service: "tcp/443", want: query.VerdictDenied, paths: 1,
		},
		{
			name: "strict: undecidable rule before permit is indeterminate",
			cfg: lab(firemon.AddressStageOriginal,
				firemon.SecurityRuleSpec{ID: "1", Action: firemon.ActionDeny, Destination: []firemon.AddressRef{firemon.NamedAddress("cdn")}},
				permit("2", "", "", "", "", "https")),
			src: "10.0.0.9", dst: "172.16.0.10", service: "tcp/443", want: query.VerdictIndeterminate, paths: 1, strict: true,
		},
		{
			// ADR 0017: the address is taken not to be one cdn resolves to.
			name: "deny by domain name before permit is a premise",
			cfg: lab(firemon.AddressStageOriginal,
				firemon.SecurityRuleSpec{ID: "1", Action: firemon.ActionDeny, Destination: []firemon.AddressRef{firemon.NamedAddress("cdn")}},
				permit("2", "", "", "", "", "https")),
			src: "10.0.0.9", dst: "172.16.0.10", service: "tcp/443", want: query.VerdictAllowed, paths: 1,
		},
		{
			name: "undecidable rule that cannot overlap is ignored",
			cfg: lab(firemon.AddressStageOriginal,
				firemon.SecurityRuleSpec{ID: "1", Action: firemon.ActionDeny, Source: []firemon.AddressRef{inline("192.0.2.0/24")}, Conditions: []firemon.Condition{firemon.ApplicationCondition("ssh")}},
				permit("2", "", "", "", "", "https")),
			src: "10.0.0.9", dst: "172.16.0.10", service: "tcp/443", want: query.VerdictAllowed, paths: 1,
		},
		{
			name: "routing splits destinations by zone",
			cfg:  lab(firemon.AddressStageOriginal, permit("1", "trust", "dmz", "", "", "https")),
			src:  "10.0.0.9", dst: "172.16.0.10,203.0.113.208", service: "tcp/443", want: query.VerdictPartial, paths: 2,
		},
		{
			name: "disabled rule is skipped",
			cfg: func() *firemon.Config {
				r := permit("1", "", "", "", "", "https")
				r.Disabled = true
				return lab(firemon.AddressStageOriginal, r)
			}(),
			src: "10.0.0.9", dst: "172.16.0.10", service: "tcp/443", want: query.VerdictDenied, paths: 1,
		},
		{
			name: "rule outside its schedule is skipped",
			cfg: func() *firemon.Config {
				r := permit("1", "", "", "", "", "https")
				r.Schedule = "nights"
				return lab(firemon.AddressStageOriginal, r)
			}(),
			src: "10.0.0.9", dst: "172.16.0.10", service: "tcp/443", want: query.VerdictDenied, paths: 1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			res, err := engine(t, tt.cfg).Query(query.Request{Src: addrs(t, tt.src), Dst: addrs(t, tt.dst), Service: svc(t, tt.service), Strict: tt.strict})
			if err != nil {
				t.Fatal(err)
			}
			if res.Verdict != tt.want || len(res.Paths) != tt.paths {
				t.Fatalf("got %s with %d paths, want %s with %d", res.Verdict, len(res.Paths), tt.want, tt.paths)
			}
		})
	}
}

func TestEngine_ShadowedPieces(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal,
		deny("1", "", "", "10.0.0.5/32", ""),
		permit("2", "trust", "dmz", "10.0.0.0/8", "172.16.0.10/32", "https"))
	res, err := engine(t, cfg).Query(query.Request{Src: addrs(t, "10.0.0.0/24"), Dst: addrs(t, "172.16.0.10"), Service: svc(t, "tcp/443")})
	if err != nil {
		t.Fatal(err)
	}
	p := res.Paths[0]
	if p.From != "trust" || p.To != "dmz" || p.Ingress != "e1" || p.Egress != "e2" {
		t.Fatalf("path %+v", p)
	}
	if got := p.Region(query.OutcomeDeny).String(); got != "10.0.0.5 -> 172.16.0.10 tcp/443" {
		t.Errorf("denied: %s", got)
	}
	if got := p.Region(query.OutcomePermit); !got.ContainsSpace(traffic.Space{Src: addrs(t, "10.0.0.0-10.0.0.4,10.0.0.6-10.0.0.255"), Dst: addrs(t, "172.16.0.10"), Service: svc(t, "tcp/443")}) {
		t.Errorf("permitted: %s", got)
	}
}

func TestEngine_DestinationNAT(t *testing.T) {
	t.Parallel()
	dnat := firemon.NATRuleSpec{
		ID:          "1",
		To:          []string{"untrust"},
		Destination: []firemon.AddressRef{inline("198.51.100.80/32")}, Services: []string{"http"},
		TranslatedDestination: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{inline("172.16.0.10/32")}, Port: 8080},
	}
	tests := []struct {
		name  string
		stage firemon.AddressStage
		rule  firemon.SecurityRuleSpec
	}{
		{"policy on translated address", firemon.AddressStageTranslated, permit("1", "untrust", "dmz", "", "172.16.0.10/32")},
		{"policy on original address with post-NAT zone", firemon.AddressStageOriginal, permit("1", "untrust", "dmz", "", "198.51.100.80/32", "http")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			cfg := lab(tt.stage, tt.rule)
			cfg.NATRules = []firemon.NATRuleSpec{dnat}
			res, err := engine(t, cfg).Query(query.Request{Src: addrs(t, "192.0.2.1"), Dst: addrs(t, "198.51.100.80"), Service: svc(t, "tcp/80")})
			if err != nil {
				t.Fatal(err)
			}
			if res.Verdict != query.VerdictAllowed || len(res.Paths) != 1 {
				t.Fatalf("got %s with %d paths", res.Verdict, len(res.Paths))
			}
			p := res.Paths[0]
			if p.DestinationNAT == nil || p.To != "dmz" || p.From != "untrust" {
				t.Fatalf("path %+v", p)
			}
			req := res.Request
			req.ToZone = "dmz"
			bound, err := engine(t, cfg).Query(req)
			if err != nil || len(bound.Paths) != 1 || bound.Paths[0].DestinationNAT == nil ||
				!bound.Paths[0].Translated.Equal(p.Translated) || bound.Paths[0].Egress != p.Egress {
				t.Fatalf("the final zone must preserve pre-routing NAT: %+v, %v", bound, err)
			}
		})
	}
}

func TestEngine_ZoneOverride(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal, permit("1", "l2-in", "l2-out", "", "", "https"))
	cfg.Zones = append(cfg.Zones, firemon.Zone{Name: "l2-in", Mode: firemon.ZoneModeLayer2}, firemon.Zone{Name: "l2-out", Mode: firemon.ZoneModeLayer2})
	res, err := engine(t, cfg).Query(query.Request{
		Src: addrs(t, "10.0.0.9"), Dst: addrs(t, "10.0.0.10"), Service: svc(t, "tcp/443"), FromZone: "l2-in", ToZone: "l2-out",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != query.VerdictAllowed {
		t.Fatalf("got %s", res.Verdict)
	}
}

func TestEngine_BridgeWithoutRoutingTable(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal, permit("1", "trust", "dmz", "", "", "https"))
	cfg.VirtualRouters, cfg.Routes, cfg.Interfaces = nil, nil, nil
	cfg.Zones[0].Mode, cfg.Zones[1].Mode, cfg.Zones[2].Mode = firemon.ZoneModeLayer2, firemon.ZoneModeLayer2, firemon.ZoneModeLayer3
	e := engine(t, cfg)
	req := query.Request{Src: addrs(t, "10.0.0.9"), Dst: addrs(t, "10.0.0.10"), Service: svc(t, "tcp/443"), FromZone: "trust", ToZone: "dmz", VirtualRouter: "vr"}
	if res, err := e.Query(req); err != nil || res.Verdict != query.VerdictAllowed {
		t.Fatalf("virtual wire with the device default routing context: %v, %v", res, err)
	}
	for _, tc := range []struct{ vr, to string }{{"unknown", "dmz"}, {"vr", "untrust"}, {"vr", ""}} {
		req.VirtualRouter, req.ToZone = tc.vr, tc.to
		if _, err := e.Query(req); err == nil {
			t.Fatalf("accepted absent router %q for destination zone %q", tc.vr, tc.to)
		}
	}
}

func TestEngine_NATLookupWithoutRoutingTable(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal)
	cfg.VirtualRouters, cfg.Routes, cfg.Interfaces = nil, nil, nil
	cfg.Semantics.NATOrder = firemon.NATOrderSingle
	cfg.Zones[0].Mode, cfg.Zones[1].Mode, cfg.Zones[2].Mode = firemon.ZoneModeLayer2, firemon.ZoneModeLayer2, firemon.ZoneModeLayer3
	cfg.NATRules = []firemon.NATRuleSpec{{ID: "pat", Source: []firemon.AddressRef{inline("10.0.0.9/32")},
		TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{inline("192.0.2.9/32")}}}}
	e := engine(t, cfg)
	for _, tc := range []struct {
		to    string
		state query.NATState
	}{{"dmz", query.NATStateActive}, {"untrust", query.NATStatePossible}} {
		uses := e.NATLookupIn(addrs(t, "10.0.0.9"), svc(t, "tcp/443"), query.NATLookupOptions{
			Destination: addrs(t, "203.0.113.9"), Bind: func(r query.Request) ([]query.Request, bool) {
				r.FromZone, r.ToZone = "trust", tc.to
				return []query.Request{r}, false
			},
		})
		if len(uses) != 1 || uses[0].State != tc.state {
			t.Fatalf("NAT from trust to %s without a routing table: %+v, want %s", tc.to, uses, tc.state)
		}
	}
}

func TestEngine_ExplicitIngressZoneKeepsInterfacePolicy(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal, permit("servers", "trust", "dmz", "", ""))
	cfg.PolicyRoutes = []firemon.PolicyRoute{{Policy: "divert", ID: "1", VirtualRouter: "vr", Interface: "e0"}}
	cfg.PolicyBindings = []firemon.PolicyBinding{{Policy: "divert", Interface: "e1"}}
	req := query.Request{Src: addrs(t, "10.0.0.5"), Dst: addrs(t, "172.16.0.5"), Service: svc(t, "tcp/443"), FromZone: "trust"}
	check := func(fw *query.Engine, r query.Request, want map[string]query.Verdict) {
		t.Helper()
		res, err := fw.Query(r)
		if err != nil || len(res.Paths) != len(want) {
			t.Fatalf("query: %v paths %+v, want %v", err, res, want)
		}
		conflict := len(want) > 1
		if conflict && res.Verdict != query.VerdictIndeterminate {
			t.Fatalf("mutually exclusive ingresses: %v", res.Verdict)
		}
		for _, path := range res.Paths {
			got := path.Verdict
			if conflict {
				if len(path.Decisions) != 1 || !path.Decisions[0].PathConflict || path.Decisions[0].Outcome != query.OutcomeUnknown {
					t.Fatalf("missing branch evidence: %+v", path.Decisions)
				}
				got = query.VerdictDenied
				if path.Decisions[0].FallbackOutcome == query.OutcomePermit {
					got = query.VerdictAllowed
				}
			}
			if w, ok := want[path.Ingress]; !ok || got != w {
				t.Fatalf("ingress %q: %v via %q, want %v", path.Ingress, path.Verdict, path.PolicyRoute, want)
			}
			delete(want, path.Ingress)
		}
	}
	check(engine(t, cfg), req, map[string]query.Verdict{"e1": query.VerdictDenied})
	cfg.Interfaces = append(cfg.Interfaces,
		firemon.Interface{Name: "second", Zone: "trust", VirtualRouter: "vr", Addresses: []netip.Prefix{prefix("10.5.0.1/24")}},
		firemon.Interface{Name: "other-vr", Zone: "trust", VirtualRouter: "other"},
		firemon.Interface{Name: "management", Zone: "trust", VirtualRouter: "vr", Management: true})
	fw := engine(t, cfg)
	check(fw, req, map[string]query.Verdict{"e1": query.VerdictDenied})
	req.Src = addrs(t, "10.5.0.4")
	check(fw, req, map[string]query.Verdict{"second": query.VerdictAllowed})
	// The default reverse route leaves a different zone. Either interface
	// in the declared zone can be the ingress.
	req.Src = addrs(t, "192.0.2.80")
	check(fw, req, map[string]query.Verdict{"e1": query.VerdictDenied, "second": query.VerdictAllowed})
	res, err := fw.QueryFromInterface(req, "second")
	if err != nil || res.Verdict != query.VerdictAllowed || len(res.Paths) != 1 || res.Paths[0].Ingress != "second" {
		t.Fatalf("known interface: %+v, %v", res, err)
	}
	// Routed source addresses cannot identify a port on a bridge.
	cfg.Zones[0].Mode = firemon.ZoneModeLayer2
	req.Src, req.ToZone = addrs(t, "10.0.0.5"), "dmz"
	check(engine(t, cfg), req, map[string]query.Verdict{"e1": query.VerdictDenied, "second": query.VerdictAllowed})
	cfg.PolicyBindings = append(cfg.PolicyBindings, firemon.PolicyBinding{Policy: "divert", Interface: "second"})
	check(engine(t, cfg), req, map[string]query.Verdict{"": query.VerdictDenied})
}

func TestEngine_ExplicitEgressZoneKeepsInterfaceNAT(t *testing.T) {
	t.Parallel()
	for _, order := range []firemon.NATOrder{firemon.NATOrderSingle, firemon.NATOrderSeparate} {
		t.Run(order.String(), func(t *testing.T) {
			t.Parallel()
			cfg := lab(firemon.AddressStageOriginal)
			cfg.Semantics.NATOrder = order
			cfg.NATRules = []firemon.NATRuleSpec{{ID: "pat", Egress: "e0", To: []string{"untrust"},
				TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeInterface}}}
			req := query.Request{Src: addrs(t, "10.0.0.5"), Dst: addrs(t, "192.0.2.8"),
				Service: svc(t, "tcp/443"), FromZone: "trust", ToZone: "untrust"}
			res, err := engine(t, cfg).Query(req)
			if err != nil || len(res.Paths) != 1 || res.Paths[0].Egress != "e0" {
				t.Fatalf("%v egress: %+v, %v", order, res, err)
			}
			p := res.Paths[0]
			if len(p.SourceNAT) != 1 || !p.Leaving().Src.Equal(addrs(t, "203.0.113.2")) {
				t.Fatalf("%v interface PAT: %+v, leaving %s", order, p.SourceNAT, p.Leaving())
			}
		})
	}
}

func TestEngine_EmptyRequest(t *testing.T) {
	t.Parallel()
	if _, err := engine(t, lab(firemon.AddressStageOriginal)).Query(query.Request{}); err == nil {
		t.Fatal("want error")
	}
}

func TestEngine_Usage(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal,
		permit("1", "", "", "10.0.0.0/8", "172.16.0.10/32"),
		permit("2", "", "", "", "", "https"))
	cfg.Addresses = append(cfg.Addresses, firemon.Address{Name: "web", Entries: []firemon.AddressEntry{firemon.PrefixEntry(prefix("172.16.0.0/28"))}})
	u := engine(t, cfg).Usage(addrs(t, "172.16.0.10"), false)
	if len(u.Objects) != 1 || u.Objects[0].Name != "web" || u.Objects[0].Relation != traffic.RelationSuperset {
		t.Errorf("objects: %+v", u.Objects)
	}
	if len(u.Rules) != 1 || u.Rules[0].Rule.ID() != "1" || u.Rules[0].Destination != traffic.RelationEqual {
		t.Errorf("rules: %+v", u.Rules)
	}
}

func portOf(p uint16) traffic.PortRange { return traffic.Port(p) }

func TestPolicySpaceDefaultsToEngineClock(t *testing.T) {
	t.Parallel()
	first := deny("timed", "", "", "", "")
	first.Window.Start = at.Add(-time.Minute)
	e := engine(t, lab(firemon.AddressStageOriginal, first, permit("rest", "", "", "", "")))
	space := req(t, "10.0.0.9", "172.16.0.10", "tcp/443").Space()
	for _, p := range []query.Path{
		e.Evaluate("trust", "dmz", space, time.Time{}),
		e.EvaluateApplication("trust", "dmz", space, "ssl", time.Time{}),
	} {
		if p.Verdict != query.VerdictDenied {
			t.Errorf("zero time skipped a currently active deny, got %v", p.Verdict)
		}
	}
	if p := e.Evaluate("trust", "dmz", space, at.Add(-time.Hour)); p.Verdict != query.VerdictAllowed {
		t.Errorf("explicit time before the deny ignored, got %v", p.Verdict)
	}
}

func TestFallbackTimeZoneCannotSettleTimedTraffic(t *testing.T) {
	t.Parallel()
	for _, timed := range []firemon.SecurityRuleSpec{
		{ID: "night", Action: firemon.ActionDeny, Schedule: "nights", Services: []string{"https"}},
		{ID: "expired", Action: firemon.ActionDeny, Window: firemon.TimeWindow{End: at.Add(-time.Hour)}, Services: []string{"https"}},
		{ID: "future", Action: firemon.ActionDeny, Window: firemon.TimeWindow{Start: at.Add(time.Hour)}, Services: []string{"https"}},
	} {
		cfg := lab(firemon.AddressStageOriginal, timed, permit("rest", "", "", "", ""))
		cfg.TimeZone, cfg.Location = "UTC", time.UTC
		explicit := engine(t, cfg)
		cfg.TimeZoneFallback = true
		fallback := engine(t, cfg)
		r := fallback.Firewall().Rules()[0]
		if r.ActiveAt(at) || r.InactiveAt(at) || r.ExpiredAt(at) || r.Decidable() ||
			fallback.Firewall().Fingerprint() == explicit.Firewall().Fingerprint() {
			t.Fatalf("unknown clock treated as confirmed UTC: %s", timed.ID)
		}
		if _, err := explicit.Firewall().PolicyTimes(at, "", []*firemon.SecurityRule{r}); !errors.Is(err, firemon.ErrScheduleProof) {
			t.Fatalf("unknown peer clock in proof: %v", err)
		}
		if _, err := fallback.Firewall().PolicyTimes(at, "nights", nil); !errors.Is(err, firemon.ErrScheduleProof) {
			t.Fatalf("unknown schedule clock in proof: %v", err)
		}
		for _, strict := range []bool{false, true} {
			q := req(t, "10.0.0.9", "172.16.0.10", "tcp/443")
			q.Strict = strict
			if got, err := fallback.Query(q); err != nil || got.Verdict != query.VerdictIndeterminate {
				t.Fatalf("missing time zone for %s: %+v %v", timed.ID, got, err)
			}
			if got, err := explicit.Query(q); err != nil || got.Verdict != query.VerdictAllowed {
				t.Fatalf("explicit UTC for %s: %+v %v", timed.ID, got, err)
			}
			q.Service = svc(t, "tcp/80")
			if got, err := fallback.Query(q); err != nil || got.Verdict != query.VerdictAllowed {
				t.Fatalf("unaffected traffic for %s: %+v %v", timed.ID, got, err)
			}
		}
	}
}

func TestPolicyRouteFoldPreservesDistinctGateways(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal, permit("1", "trust", "dmz", "", ""))
	cfg.PolicyBindings = []firemon.PolicyBinding{{Policy: "divert", Interface: "e1"}}
	first := firemon.PolicyRoute{
		ID: "ops", Policy: "divert", Interface: "e2", VirtualRouter: "vr", NextHop: netip.MustParseAddr("172.16.0.2"),
		Conditions: []firemon.Condition{firemon.Criterion(firemon.ConditionUser, "user ops", "ops")},
	}
	second := firemon.PolicyRoute{ID: "default", Policy: "divert", Interface: "e2", VirtualRouter: "vr", NextHop: netip.MustParseAddr("172.16.0.3")}
	cfg.PolicyRoutes = []firemon.PolicyRoute{first, second}
	e := engine(t, cfg)
	for _, strict := range []bool{true, false} {
		res, err := e.Query(query.Request{Src: addrs(t, "10.0.0.5"), Dst: addrs(t, "198.51.100.80"), Service: svc(t, "tcp/443"), Strict: strict})
		if err != nil || len(res.Paths) != 2 {
			t.Fatalf("strict=%t, expected two forwarding decisions: %+v, %v", strict, res, err)
		}
		want := map[netip.Addr]bool{first.NextHop: true, second.NextHop: false}
		for _, path := range res.Paths {
			taken, found := want[path.PolicyNextHop]
			if !found || !path.PolicyForwarded || len(path.Conditions) != 1 || path.Conditions[0].Matches != taken {
				t.Fatalf("strict=%t, unexpected path via %v with %+v", strict, path.PolicyNextHop, path.Conditions)
			}
			delete(want, path.PolicyNextHop)
		}
	}
}
