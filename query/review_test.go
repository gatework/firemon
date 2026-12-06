package query_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// Regression tests for the second review round. Each test name carries the
// finding number of the plan (Q1-Q13).

func queryOne(t *testing.T, cfg *firemon.Config, req query.Request) *query.Result {
	t.Helper()
	res, err := engine(t, cfg).Query(req)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func req(t *testing.T, src, dst, service string) query.Request {
	t.Helper()
	return query.Request{Src: addrs(t, src), Dst: addrs(t, dst), Service: svc(t, service)}
}

func TestQ1_UnreachableNextHopFallsThrough(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal, permit("1", "trust", "untrust", "", "", "https"))
	cfg.Routes = append(cfg.Routes, firemon.Route{VirtualRouter: "vr", Destination: prefix("203.0.113.0/24"), NextHop: netip.MustParseAddr("192.0.2.99")})
	res := queryOne(t, cfg, req(t, "10.0.0.9", "203.0.113.208", "tcp/443"))
	if res.Verdict != query.VerdictAllowed || !res.Unrouted.IsEmpty() || res.Paths[0].To != "untrust" {
		t.Fatalf("got %s unrouted %s", res.Verdict, res.Unrouted)
	}
}

func TestQ2_AddressFamiliesStaySeparate(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal, permit("1", "", "", "", "", "https"))
	res := queryOne(t, cfg, req(t, "any", "172.16.0.10", "tcp/443"))
	for _, p := range res.Paths {
		if p.Original.Src.Overlaps(traffic.AnyIPv6()) {
			t.Fatalf("IPv6 source reached an IPv4 destination: %s", p.Original)
		}
	}
	if res.Verdict == query.VerdictIndeterminate {
		t.Fatal("IPv4-only routing must not make an IPv4 request indeterminate")
	}
}

func dnatTo(zone string) firemon.NATRuleSpec {
	return firemon.NATRuleSpec{
		ID: "d1", To: []string{zone},
		TranslatedDestination: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{inline("172.16.0.10/32")}},
	}
}

func TestQ3_DestinationNATChecksTheZoneOfTheRequestPart(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageTranslated, permit("1", "", "", "", "", ""))
	cfg.NATRules = []firemon.NATRuleSpec{dnatTo("untrust")}
	res := queryOne(t, cfg, req(t, "203.0.113.9", "10.0.0.50", "tcp/80"))
	for _, p := range res.Paths {
		if p.DestinationNAT != nil {
			t.Fatalf("traffic routed to trust was translated by a rule for untrust: %+v", p)
		}
	}
	res = queryOne(t, cfg, req(t, "10.0.0.9", "203.0.113.208", "tcp/80"))
	if res.Paths[0].DestinationNAT == nil || res.Paths[0].To != "dmz" {
		t.Fatalf("traffic to untrust must be translated to the dmz server: %+v", res.Paths)
	}
}

func TestQ4_UndecidableNATMakesThePathUnknown(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageTranslated, permit("1", "", "", "", "", ""))
	n := dnatTo("untrust")
	n.To = nil
	n.Destination = []firemon.AddressRef{firemon.NamedAddress("cdn")} // FQDN: undecidable
	cfg.NATRules = []firemon.NATRuleSpec{n}
	res := queryOne(t, cfg, req(t, "10.0.0.9", "203.0.113.208", "tcp/80"))
	if res.Verdict != query.VerdictIndeterminate || len(res.Paths[0].NATUncertain) == 0 {
		t.Fatalf("got %s %v", res.Verdict, res.Paths[0].NATUncertain)
	}
}

func TestQ4_ExemptionConsumesTheTraffic(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageTranslated, permit("1", "", "", "", "", ""))
	exempt := firemon.NATRuleSpec{ID: "x", Destination: []firemon.AddressRef{inline("203.0.113.208/32")},
		TranslatedDestination: firemon.Translation{Mode: firemon.TranslationModeNone}}
	cfg.NATRules = []firemon.NATRuleSpec{exempt, dnatTo("untrust")}
	res := queryOne(t, cfg, req(t, "10.0.0.9", "203.0.113.208", "tcp/80"))
	if path := res.Paths[0]; path.DestinationNAT != nil || len(path.Exemptions) != 1 || path.Exemptions[0].Rule.Spec().ID != "x" {
		t.Fatal("the first exemption must be reported without a destination translation")
	}
}

// A no-NAT hit decides matching traffic while leaving its packet untouched.
func TestExemptionLookupCoverage(t *testing.T) {
	for _, order := range []firemon.NATOrder{firemon.NATOrderSingle, firemon.NATOrderSeparate} {
		t.Run(order.String(), func(t *testing.T) {
			cfg := lab(firemon.AddressStageOriginal, permit("allow", "", "", "", "", ""))
			cfg.Semantics.NATOrder = order
			cfg.NATRules = []firemon.NATRuleSpec{
				{ID: "vpn", From: []string{"trust"}, Source: []firemon.AddressRef{inline("10.0.0.10/32")}, TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeNone}},
				{ID: "pat", From: []string{"trust"}, Source: []firemon.AddressRef{inline("10.0.0.0/24")}, TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeInterface, Interface: "e0"}},
			}
			e := engine(t, cfg)
			target := addrs(t, "203.0.113.208")
			for _, tc := range []struct {
				src  string
				want query.NATState
				by   string
			}{
				{"10.0.0.10", query.NATStateShadowed, "vpn"},
				{"10.0.0.11", query.NATStateActive, ""},
				{"10.0.0.10/31", query.NATStatePartiallyShadowed, "vpn"},
			} {
				src := addrs(t, tc.src)
				uses := e.NATLookupIn(src, svc(t, "tcp/22"), query.NATLookupOptions{Source: src, Destination: target})
				found, exempt := false, false
				for _, u := range uses {
					switch u.RuleID {
					case "pat":
						found = true
						if u.State != tc.want || u.ShadowedBy != tc.by {
							t.Errorf("%s: PAT %s by %s, want %s by %s", tc.src, u.State, u.ShadowedBy, tc.want, tc.by)
						}
					case "vpn":
						exempt = true
						if u.State != query.NATStateActive || u.Role != query.NATRoleExempt {
							t.Errorf("%s: unexpected exemption %v", tc.src, u)
						}
					}
				}
				if !found || exempt != (tc.by != "") {
					t.Errorf("%s: missing or unexpected evidence: %+v", tc.src, uses)
				}
			}
			path := queryOne(t, cfg, req(t, "10.0.0.10", "203.0.113.208", "tcp/22")).Paths[0]
			if len(path.Exemptions) != 1 || !path.Leaving().Equal(path.Original) || len(path.SourceNAT) != 0 {
				t.Fatalf("exempt packet or evidence changed: %+v", path.Exemptions)
			}
		})
	}
}

// An unresolved destination cannot confirm a destination-specific exemption.
func TestUnresolvedExemption(t *testing.T) {
	for _, order := range []firemon.NATOrder{firemon.NATOrderSeparate, firemon.NATOrderSingle} {
		t.Run(order.String(), func(t *testing.T) {
			cfg := lab(firemon.AddressStageOriginal, permit("allow", "trust", "untrust", "", ""))
			cfg.Semantics.NATOrder = order
			cfg.NATRules = []firemon.NATRuleSpec{{
				ID: "vpn", From: []string{"trust"}, Destination: []firemon.AddressRef{inline("198.51.100.9/32")},
				TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeNone},
			}}
			r := query.Request{Src: addrs(t, "10.0.0.4"), DstDomains: []string{"service.example.invalid"}, Service: svc(t, "tcp/443")}
			got := queryOne(t, cfg, r)
			if got.Verdict != query.VerdictIndeterminate || len(got.Paths) != 1 ||
				len(got.Paths[0].Exemptions) != 0 || len(got.Paths[0].NATUncertain) != 1 || got.Paths[0].NATUncertain[0].ID() != "vpn" {
				t.Fatalf("unresolved exemption: %s, paths %+v", got.Verdict, got.Paths)
			}
			cfg.NATRules[0].Disabled = true
			got = queryOne(t, cfg, r)
			if got.Verdict != query.VerdictAllowed || len(got.Paths) != 1 || len(got.Paths[0].Exemptions) != 0 {
				t.Fatalf("disabled exemption: %s, paths %+v", got.Verdict, got.Paths)
			}
		})
	}
}

func TestQ5_SingleOrderNATIsFirstMatchAcrossSides(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal, permit("1", "", "", "", "", ""))
	cfg.Semantics.NATOrder = firemon.NATOrderSingle
	snatOnly := firemon.NATRuleSpec{ID: "s1", Precedence: 1, From: []string{"trust"},
		TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeInterface, Interface: "e0"}}
	dnat := dnatTo("untrust")
	dnat.Precedence = 2
	cfg.NATRules = []firemon.NATRuleSpec{snatOnly, dnat}
	res := queryOne(t, cfg, req(t, "10.0.0.9", "203.0.113.208", "tcp/80"))
	p := res.Paths[0]
	if p.DestinationNAT != nil || len(p.SourceNAT) != 1 || p.SourceNAT[0].Rule.Spec().ID != "s1" {
		t.Fatalf("the first matching rule decides both sides: dnat %v snat %v", p.DestinationNAT, p.SourceNAT)
	}
}

func TestQ6Q7_StaticNATNarrowsAndChecksZones(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageTranslated, permit("1", "", "", "", "", ""))
	cfg.StaticMappings = []firemon.StaticMappingSpec{{
		ID: "b1", Real: firemon.InlineAddress(firemon.PrefixEntry(prefix("10.0.0.0/31"))),
		Mapped: firemon.InlineAddress(firemon.PrefixEntry(prefix("198.51.100.0/31"))), Zones: []string{"untrust"},
	}}
	res := queryOne(t, cfg, query.Request{Src: addrs(t, "192.0.2.1"), Dst: addrs(t, "198.51.100.1"), Service: svc(t, "tcp/22"), FromZone: "untrust"})
	p := res.Paths[0]
	if p.DestinationNAT == nil || p.Original.Dst.String() != "198.51.100.1" || p.Policy.Dst.String() != "10.0.0.1" {
		t.Fatalf("inbound static NAT: %+v", p)
	}
	res = queryOne(t, cfg, query.Request{Src: addrs(t, "172.16.0.5"), Dst: addrs(t, "198.51.100.1"), Service: svc(t, "tcp/22"), FromZone: "dmz"})
	if res.Paths[0].DestinationNAT != nil {
		t.Fatal("the mapping is visible only from untrust")
	}
}

func TestQ9_EgressUsesTheIngressRoutingContext(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal, permit("1", "", "", "", "", ""))
	cfg.VirtualRouters = append(cfg.VirtualRouters, firemon.VirtualRouter{Name: "vr2"})
	cfg.Zones = append(cfg.Zones, firemon.Zone{Name: "lab"}, firemon.Zone{Name: "lab-out"})
	cfg.Interfaces = append(cfg.Interfaces,
		firemon.Interface{Name: "e9", Zone: "lab", VirtualRouter: "vr2", Addresses: []netip.Prefix{prefix("192.168.9.1/24")}},
		firemon.Interface{Name: "e8", Zone: "lab-out", VirtualRouter: "vr2", Addresses: []netip.Prefix{prefix("192.168.8.1/24")}})
	cfg.Routes = append(cfg.Routes, firemon.Route{VirtualRouter: "vr", Destination: prefix("192.168.9.0/24"), NextVirtualRouter: "vr2"})
	res := queryOne(t, cfg, req(t, "192.168.9.5", "192.168.8.5", "tcp/22"))
	if len(res.Paths) != 1 || res.Paths[0].From != "lab" || res.Paths[0].To != "lab-out" {
		t.Fatalf("paths %+v unrouted %s", res.Paths, res.Unrouted)
	}
	// A zone declaration still follows the specific reverse route into
	// vr2, even when the initial table has another interface in that zone.
	cfg.Interfaces = append(cfg.Interfaces, firemon.Interface{Name: "local", Zone: "lab", VirtualRouter: "vr"})
	bound := res.Request
	bound.FromZone = "lab"
	res = queryOne(t, cfg, bound)
	if len(res.Paths) != 1 || res.Paths[0].Ingress != "e9" || res.Paths[0].Egress != "e8" || res.Paths[0].VirtualRouter != "vr2" {
		t.Fatalf("declared zone lost next-VR ingress: %+v", res.Paths)
	}
}

func TestQ10_PathBudgetMarksIncomplete(t *testing.T) {
	t.Parallel()
	fw, err := firemon.Compile(lab(firemon.AddressStageOriginal, permit("1", "", "", "", "", "")))
	if err != nil {
		t.Fatal(err)
	}
	e := query.New(fw, query.Options{Now: func() time.Time { return at }, MaxPaths: 1})
	res, err := e.Query(req(t, "10.0.0.9", "172.16.0.10,203.0.113.208", "tcp/22"))
	if err != nil {
		t.Fatal(err)
	}
	if !res.Incomplete || res.Verdict != query.VerdictIndeterminate {
		t.Fatalf("got incomplete=%v %s", res.Incomplete, res.Verdict)
	}
}

func TestQ11_RecurrenceBoundaries(t *testing.T) {
	t.Parallel()
	day := time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC)
	allDay := firemon.Recurrence{Start: 8 * time.Hour, End: 8 * time.Hour}
	if !allDay.Contains(day.Add(3*time.Hour)) || !allDay.Contains(day.Add(20*time.Hour)) {
		t.Error("Start == End covers the whole day")
	}
}

func TestQ12_EqualCostRoutesAllCarryTraffic(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal, permit("1", "", "", "", "", ""))
	cfg.Routes = append(cfg.Routes, firemon.Route{VirtualRouter: "vr", Destination: prefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("172.16.0.254")})
	res := queryOne(t, cfg, req(t, "10.0.0.9", "203.0.113.208", "tcp/22"))
	if len(res.Paths) != 2 {
		t.Fatalf("want one path per equal-cost route, got %d", len(res.Paths))
	}
}

func TestQ13_MappedIPv4(t *testing.T) {
	t.Parallel()
	s := traffic.NewAddressSet(netip.MustParsePrefix("::ffff:10.0.0.0/104"))
	if !s.Contains(netip.MustParseAddr("10.1.1.1")) || !s.Contains(netip.MustParseAddr("::ffff:10.1.1.1")) {
		t.Fatalf("mapped prefix %s", s)
	}
}
