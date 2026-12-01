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
			cfg.DynamicNATs = []firemon.DynamicNAT{{ID: "publish", Destination: []firemon.AddressRef{inline("198.51.100.8/32")},
				TranslatedDestination: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{inline("172.16.0.5/32")}, Port: tc.port}}}
			cfg.Services = append(cfg.Services,
				firemon.Service{Name: "echo", Entries: []firemon.ServiceEntry{firemon.PortEntry(traffic.ProtocolICMP, traffic.ICMPRange(8, 0, 255))}},
				firemon.Service{Name: "reply", Entries: []firemon.ServiceEntry{firemon.PortEntry(traffic.ProtocolICMP, traffic.ICMPRange(0, 0, 255))}},
				firemon.Service{Name: "redirect", Entries: []firemon.ServiceEntry{{Protocol: traffic.ProtocolTCP, Src: traffic.Port(3010), Dst: traffic.AnyPort}}})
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
	cfg.DynamicNATs = []firemon.DynamicNAT{{ID: "nat-http", Services: []string{"http"},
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
	cfg.StaticNATs = []firemon.StaticNAT{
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
