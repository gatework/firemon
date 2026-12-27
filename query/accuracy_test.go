package query_test

import (
	"net/netip"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func TestPolicyRouteAfterDNATKeepsOriginalService(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		port uint16
	}{{"address only", 0}, {"port translation", 8443}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cfg := lab(firemon.AddressStageOriginal, permit("web", "trust", "dmz", "", "", "http", "reply"), permit("secure", "trust", "untrust", "", "", "https", "echo"))
			cfg.NATRules = []firemon.NATRuleSpec{{ID: "publish", Destination: []firemon.AddressRef{inline("198.51.100.8/32")},
				TranslatedDestination: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{inline("172.16.0.5/32")}, Port: tc.port}}}
			cfg.Services = append(cfg.Services,
				firemon.Service{Name: "echo", Entries: []firemon.ServiceEntry{firemon.PortEntry(traffic.ProtocolICMP, traffic.ICMPRange(8, 0, 255))}},
				firemon.Service{Name: "reply", Entries: []firemon.ServiceEntry{firemon.PortEntry(traffic.ProtocolICMP, traffic.ICMPRange(0, 0, 255))}},
				firemon.Service{Name: "redirect", Entries: []firemon.ServiceEntry{{Protocol: traffic.ProtocolTCP, Src: traffic.Port(3010), Dst: traffic.AnyPort()}}})
			cfg.PolicyRoutes = []firemon.PolicyRoute{{Policy: "split", ID: "1", Interface: "e0", Services: []string{"redirect", "echo"}}}
			cfg.PolicyBindings = []firemon.PolicyBinding{{Policy: "split", Zone: "trust"}}
			res := queryOne(t, cfg, req(t, "10.0.0.5", "198.51.100.8", "tcp/80<-4010,tcp/443<-3010,icmp/8,icmp/0"))
			if res.Verdict != query.VerdictAllowed || len(res.Paths) != 2 {
				t.Fatalf("%v with %d paths", res.Verdict, len(res.Paths))
			}
			for _, p := range res.Paths {
				want := "tcp/80<-4010,icmp/0"
				if p.To == "untrust" {
					want = "tcp/443<-3010,icmp/8"
				}
				if !p.Original.Service.Equal(svc(t, want)) || p.DestinationNAT == nil ||
					p.DestinationNAT.Space.Len() != 1 || !p.DestinationNAT.Space.Bounds().Equal(p.Original) {
					t.Fatalf("to %s: original %s, NAT %+v", p.To, p.Original, p.DestinationNAT)
				}
			}
		})
	}
}

func TestSourceNATForOnlyOneService(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageTranslated, permit("1", "", "", "", "", ""))
	cfg.NATRules = []firemon.NATRuleSpec{{ID: "nat-http", Services: []string{"http"},
		TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{inline("192.0.2.10/32")}}}}
	r := req(t, "10.0.0.9", "203.0.113.208", "tcp/80,tcp/443")
	res := queryOne(t, cfg, r)
	var rewritten, inputs traffic.Region
	for _, p := range res.Paths {
		for _, tr := range p.Translations() {
			inputs = inputs.Add(tr.Original)
			rewritten = rewritten.Add(tr.Translated)
		}
	}
	before := req(t, "10.0.0.9", "203.0.113.208", "tcp/80").Space()
	after := req(t, "192.0.2.10", "203.0.113.208", "tcp/80").Space()
	if inputs.Len() != 1 || !inputs.Spaces()[0].Equal(before) || rewritten.Len() != 1 || !rewritten.Spaces()[0].Equal(after) {
		t.Fatalf("source NAT before %s after %s", inputs, rewritten)
	}
}

func TestOriginalPartRestoresDNATDestinationAndPort(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageTranslated, permit("web", "", "", "", ""))
	cfg.NATRules = []firemon.NATRuleSpec{
		{ID: "publish", Destination: []firemon.AddressRef{inline("198.51.100.8/32")}, Services: []string{"http"},
			TranslatedDestination: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{inline("172.16.0.5/32")}, Port: 8443}},
	}
	original := req(t, "10.0.0.4-10.0.0.5", "198.51.100.8", "tcp/80<-3010")
	res := queryOne(t, cfg, original)
	if len(res.Paths) != 1 {
		t.Fatalf("expected one path, got %v", res)
	}
	path := res.Paths[0]
	seen := req(t, "10.0.0.5", "172.16.0.5", "tcp/8443<-3010").Space()
	want := req(t, "10.0.0.5", "198.51.100.8", "tcp/80<-3010").Space()
	if got := path.OriginalPart(seen); !got.Equal(want) {
		t.Fatalf("original traffic %s, want %s", got, want)
	}
}

func TestH1_InterleavedEqualCostRoutes(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal, permit("1", "", "", "", "", ""))
	cfg.Routes = append(cfg.Routes,
		firemon.Route{VirtualRouter: "vr", Destination: prefix("192.0.2.0/24"), NextHop: netip.MustParseAddr("203.0.113.1")},
		firemon.Route{VirtualRouter: "vr", Destination: prefix("198.51.100.0/24"), NextHop: netip.MustParseAddr("203.0.113.1")},
		firemon.Route{VirtualRouter: "vr", Destination: prefix("192.0.2.0/24"), NextHop: netip.MustParseAddr("172.16.0.254")},
	)
	res := queryOne(t, cfg, req(t, "10.0.0.9", "192.0.2.10", "tcp/22"))
	if len(res.Paths) != 2 {
		t.Fatalf("both equal-cost routes declared apart must carry traffic, got %d paths", len(res.Paths))
	}
}

func TestH1_RecursiveNextHopIndependentOfOrder(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal, permit("1", "", "", "", "", ""))
	cfg.Routes = append(cfg.Routes,
		firemon.Route{VirtualRouter: "vr", Destination: prefix("192.0.2.0/24"), NextHop: netip.MustParseAddr("198.18.0.1")},
		firemon.Route{VirtualRouter: "vr", Destination: prefix("198.18.0.0/24"), NextHop: netip.MustParseAddr("172.16.0.254")},
	)
	res := queryOne(t, cfg, req(t, "10.0.0.9", "192.0.2.10", "tcp/22"))
	if len(res.Paths) != 1 || res.Paths[0].To != "dmz" {
		t.Fatalf("the next hop resolves through the more specific route to dmz: %+v", res.Paths)
	}
}

func TestH2_OneBudgetPerQuery(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal, permit("1", "", "", "", "", ""))
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := req(t, "10.0.0.9", "203.0.113.208", "tcp/443")
	r.DstDomains = []string{"a.example", "b.example", "c.example"}
	r.Applications = []string{"ssl", "web-browsing"}
	res, err := query.New(fw, query.Options{MaxPaths: 2}).Query(r)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Paths) > 2 || !res.Incomplete || res.Verdict != query.VerdictIndeterminate {
		t.Fatalf("budget of 2 paths across targets: %d paths, incomplete %v, %s", len(res.Paths), res.Incomplete, res.Verdict)
	}
}

func TestH7_UnresolvedDomainFromIPv6Source(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageOriginal, permit("1", "", "", "", "", ""))
	cfg.Interfaces[0].Addresses = append(cfg.Interfaces[0].Addresses, prefix("2001:db8::2/64"))
	cfg.Interfaces[1].Addresses = append(cfg.Interfaces[1].Addresses, prefix("2001:db8:1::1/64"))
	cfg.Routes = append(cfg.Routes, firemon.Route{VirtualRouter: "vr", Destination: prefix("::/0"), NextHop: netip.MustParseAddr("2001:db8::1")})
	r := req(t, "2001:db8:1::9", "203.0.113.208", "tcp/443")
	r.Dst = r.Dst.Subtract(r.Dst)
	r.DstDomains = []string{"www.example.com"}
	res := queryOne(t, cfg, r)
	if len(res.Paths) != 1 || res.Paths[0].To != "untrust" {
		t.Fatalf("an IPv6 client reaches the name by the IPv6 default route: %+v", res.Paths)
	}
}

func TestM1_SourceDomainStaysUndecidableForDomainTargets(t *testing.T) {
	t.Parallel()
	r := permit("1", "", "", "", "")
	r.Source = []firemon.AddressRef{firemon.NamedAddress("cdn")}
	r.Destination = []firemon.AddressRef{firemon.NamedAddress("cdn")}
	fw, err := firemon.Compile(lab(firemon.AddressStageOriginal, r))
	if err != nil {
		t.Fatal(err)
	}
	rule, _ := fw.Rule("1")
	if rule.DecidableFor(true, false) {
		t.Fatal("a source FQDN is not decided by the destination domain of the target")
	}
}

func TestM3_StaticSourceNATIsFirstMatch(t *testing.T) {
	t.Parallel()
	cfg := lab(firemon.AddressStageTranslated, permit("1", "", "", "", ""))
	cfg.StaticMappings = []firemon.StaticMappingSpec{
		{ID: "1", VirtualRouter: "vr", Real: inline("10.0.0.9/32"), Mapped: inline("198.51.100.9/32")},
		{ID: "2", VirtualRouter: "vr", Real: inline("10.0.0.0/24"), Mapped: inline("198.51.100.0/24")},
	}
	res := queryOne(t, cfg, req(t, "10.0.0.9", "203.0.113.208", "tcp/443"))
	if len(res.Paths) != 1 || len(res.Paths[0].SourceNAT) != 1 {
		t.Fatalf("one mapping translates each source: %+v", res.Paths)
	}
	if h := res.Paths[0].SourceNAT[0]; h.Static.Spec().ID != "1" || h.Translated.String() != "198.51.100.9" {
		t.Fatalf("the first mapping wins: %s -> %s", h.Static.Spec().ID, h.Translated)
	}
}

func TestNATTranslationAddressFamily(t *testing.T) {
	t.Parallel()
	for _, order := range []firemon.NATOrder{firemon.NATOrderSingle, firemon.NATOrderSeparate} {
		for _, side := range []firemon.NATKind{firemon.NATKindSource, firemon.NATKindDestination} {
			t.Run(order.String()+"/"+side.String(), func(t *testing.T) {
				t.Parallel()
				for _, compatible := range []bool{false, true} {
					cfg := lab(firemon.AddressStageOriginal, permit("web", "", "", "", "", "https"))
					cfg.Semantics.NATOrder = order
					pool := firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{inline("2001:db8::7/128")}}
					if compatible {
						pool.Addresses = append(pool.Addresses, inline("172.16.0.7/32"))
					}
					n := firemon.NATRuleSpec{ID: "mapping"}
					if side == firemon.NATKindSource {
						n.TranslatedSource = pool
					} else {
						n.TranslatedDestination = pool
						cfg.Routes = nil // Only the compatible backend has a route.
					}
					cfg.NATRules = []firemon.NATRuleSpec{n}
					res := queryOne(t, cfg, req(t, "10.0.0.9", "198.51.100.7", "tcp/443"))
					if len(res.Paths) != 1 {
						t.Fatalf("compatible %v: got %d paths, verdict %v", compatible, len(res.Paths), res.Verdict)
					}
					p := res.Paths[0]
					if !compatible {
						if res.Verdict != query.VerdictIndeterminate || len(p.NATUncertain) != 1 || p.NATUncertain[0].ID() != n.ID || len(p.Translations()) != 0 {
							t.Fatalf("incompatible pool: verdict %v, uncertain %v, translations %v", res.Verdict, p.NATUncertain, p.Translations())
						}
						continue
					}
					translations := p.Translations()
					if res.Verdict != query.VerdictAllowed || len(translations) != 1 {
						t.Fatalf("dual-stack pool: verdict %v, translations %v", res.Verdict, translations)
					}
					got := translations[0].Translated
					mapped := got.Src
					if side == firemon.NATKindDestination {
						mapped = got.Dst
					}
					if !mapped.Equal(addrs(t, "172.16.0.7")) {
						t.Fatalf("IPv4 packet translated to %v", got)
					}
				}
			})
		}
	}
}

// A configured one-to-one mapping with an unprovable translation still
// participates in first match on the side and zones it could match.
func TestUncertainStaticMapping(t *testing.T) {
	t.Parallel()
	v4Inside, v4Public := inline("10.0.0.9/32"), inline("198.51.100.7/32")
	v6, missing := inline("2001:db8::7/128"), firemon.AddressRef{Name: "missing"}
	for _, order := range []firemon.NATOrder{firemon.NATOrderSingle, firemon.NATOrderSeparate} {
		for _, tc := range []struct {
			name, src, dst               string
			real, mapped                 firemon.AddressRef
			noRoute, disabled, uncertain bool
		}{
			{"inbound cross-family", "203.0.113.1", "198.51.100.7", v6, v4Public, true, false, true},
			{"outbound cross-family", "10.0.0.9", "203.0.113.9", v4Inside, v6, false, false, true},
			{"unknown real", "203.0.113.1", "198.51.100.7", missing, v4Public, false, false, true},
			{"unknown mapped", "10.0.0.9", "203.0.113.9", v4Inside, missing, false, false, true},
			{"unknown source selector", "10.0.0.8", "203.0.113.9", missing, v4Public, false, false, true},
			{"unknown destination selector", "203.0.113.1", "198.51.100.8", v4Inside, missing, false, false, true},
			{"other real", "10.0.0.8", "203.0.113.9", v4Inside, missing, false, false, false},
			{"other mapped", "203.0.113.1", "198.51.100.8", missing, v4Public, false, false, false},
			{"other egress", "10.0.0.9", "172.16.0.12", v4Inside, missing, false, false, false},
			{"disabled", "203.0.113.1", "198.51.100.7", v6, v4Public, false, true, false},
		} {
			t.Run(order.String()+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				cfg := lab(firemon.AddressStageOriginal, permit("web", "", "", "", "", "https"))
				cfg.Semantics.NATOrder = order
				if tc.noRoute {
					cfg.Routes = nil
				}
				cfg.StaticMappings = []firemon.StaticMappingSpec{{ID: "one-to-one", Real: tc.real, Mapped: tc.mapped, From: []string{"trust"}, Zones: []string{"untrust"}, Disabled: tc.disabled}}
				r := queryOne(t, cfg, req(t, tc.src, tc.dst, "tcp/443"))
				if len(r.Paths) != 1 {
					t.Fatalf("expected a path, got %v", r)
				}
				p := r.Paths[0]
				if tc.uncertain {
					if r.Verdict != query.VerdictIndeterminate || len(p.NATUncertain) != 1 || p.NATUncertain[0].ID() != "one-to-one" || len(p.Translations()) != 0 {
						t.Fatalf("unproven static translation: %v, uncertain %v, translations %v", r.Verdict, p.NATUncertain, p.Translations())
					}
				} else if r.Verdict != query.VerdictAllowed || len(p.NATUncertain) != 0 {
					t.Fatalf("excluded mapping affected unrelated traffic: %v, uncertain %v", r.Verdict, p.NATUncertain)
				}
			})
		}
	}
}

func TestPartialUncertainSourceNAT(t *testing.T) {
	t.Parallel()
	for _, stage := range []firemon.AddressStage{firemon.AddressStageOriginal, firemon.AddressStageTranslated} {
		t.Run(stage.String(), func(t *testing.T) {
			t.Parallel()
			cfg := lab(stage, permit("web", "", "", "", ""))
			cfg.Semantics.NATOrder = firemon.NATOrderSeparate
			pool := func(s string, port uint16) firemon.Translation {
				return firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{inline(s)}, Port: port}
			}
			cfg.NATRules = []firemon.NATRuleSpec{
				{ID: "web", Services: []string{"http"}, TranslatedDestination: pool("172.16.0.5/32", 443)},
				{ID: "family", Source: []firemon.AddressRef{inline("10.0.0.9/32")}, Destination: []firemon.AddressRef{inline("172.16.0.5/32")}, Services: []string{"https"}, TranslatedSource: pool("2001:db8::7/128", 0)},
				{ID: "fallback", TranslatedSource: pool("192.0.2.7/32", 0)},
			}
			r := req(t, "10.0.0.9-10.0.0.10", "198.51.100.7", "tcp/80<-5000,tcp/443")
			r.Strict = true
			fw, err := firemon.Compile(cfg)
			if err != nil {
				t.Fatal(err)
			}
			e := query.New(fw, query.Options{})
			combined, err := e.Query(r)
			if err != nil || combined.Verdict == query.VerdictAllowed {
				t.Fatalf("combined verdict: %v, error: %v", combined.Verdict, err)
			}
			for _, src := range []string{"10.0.0.9", "10.0.0.10"} {
				for _, port := range []string{"tcp/80<-5000", "tcp/443"} {
					one := req(t, src, "198.51.100.7", port)
					one.Strict = true
					single, err := e.Query(one)
					if err != nil || len(single.Paths) != 1 {
						t.Fatalf("single query: %v, %v", single, err)
					}
					matches := 0
					for _, p := range combined.Paths {
						if !p.Original.Overlaps(one.Space()) {
							continue
						}
						matches++
						if p.Verdict != single.Verdict {
							t.Fatalf("%s: combined %s, single %s", one.Space(), p.Verdict, single.Verdict)
						}
						if src == "10.0.0.9" && port == "tcp/80<-5000" {
							if p.Verdict != query.VerdictIndeterminate || len(p.NATUncertain) != 1 || p.NATUncertain[0].ID() != "family" || len(p.Translations()) != 0 || !p.Leaving().IsEmpty() {
								t.Fatalf("unresolved translation for %s: %+v", p.Original, p)
							}
						} else if p.Verdict != query.VerdictAllowed || !p.Leaving().Src.Equal(addrs(t, "192.0.2.7")) {
							t.Fatalf("fallback for %s: %s, leaving %s", p.Original, p.Verdict, p.Leaving())
						}
					}
					if matches != 1 {
						t.Fatalf("%s occurred on %d paths", one.Space(), matches)
					}
				}
			}
			limited, err := query.New(fw, query.Options{MaxPaths: 1}).Query(r)
			if err != nil || !limited.Incomplete || len(limited.Paths) > 1 {
				t.Fatalf("path budget: %+v, %v", limited, err)
			}
		})
	}
}

func TestUnresolvedDomainKeepsPolicyRouteIPBounds(t *testing.T) {
	cfg := lab(firemon.AddressStageOriginal, permit("unrelated", "trust", "dmz", "", "192.0.2.0/24"), permit("fallback", "", "", "", ""))
	cfg.PolicyBindings = []firemon.PolicyBinding{{Zone: "trust", Policy: "split"}}
	cfg.PolicyRoutes = []firemon.PolicyRoute{{Policy: "split", ID: "7", Interface: "e2", Destination: []firemon.AddressRef{inline("198.51.100.0/24")}}}
	r := req(t, "10.0.0.9", "198.51.100.1", "tcp/443")
	r.Dst, r.DstDomains = traffic.AddressSet{}, []string{"target.example"}
	res := queryOne(t, cfg, r)
	bound := req(t, "10.0.0.9", "198.51.100.0/24", "tcp/443").Dst
	if len(res.Paths) != 2 {
		t.Fatalf("paths %d", len(res.Paths))
	}
	for _, p := range res.Paths {
		if len(p.Conditions) != 1 || (p.To == "dmz" && !p.Policy.Dst.Equal(bound)) || (p.To != "dmz" && p.Policy.Dst.Overlaps(bound)) {
			t.Fatalf("inconsistent destination bound for %s: %s", p.To, p.Policy.Dst)
		}
		if len(p.Decisions) != 1 || len(p.Decisions[0].Possible) != 0 || p.Decisions[0].Rule.ID() != "fallback" {
			t.Fatalf("unexpected first match for %s", p.To)
		}
	}
}
