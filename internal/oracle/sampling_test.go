package oracle_test

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/internal/oracle"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func compileSample(t *testing.T, cfg *firemon.Config) *firemon.Firewall {
	t.Helper()
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return fw
}

func TestPolicyPoint(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		service string
		single  bool
	}{
		{"icmp/3/4", true}, {"icmpv6/128/0", true}, {"47", true},
		{"tcp/443<-1000", true}, {"udp/53<-5000", true}, {"sctp/9000<-1234", true},
		{"icmp/3", false}, {"ip/47-48", false}, {"tcp/443", false}, {"udp/53-54<-5000", false},
	} {
		t.Run(tc.service, func(t *testing.T) {
			t.Parallel()
			set, err := traffic.ParseServiceSet(tc.service)
			if err != nil {
				t.Fatal(err)
			}
			addr := host(netip.MustParseAddr("192.0.2.1"))
			if tc.service == "icmpv6/128/0" {
				addr = host(netip.MustParseAddr("2001:db8::1"))
			}
			p, ok := point(traffic.Space{Src: addr, Dst: addr, Service: set}, oracle.Packet{})
			if ok != tc.single || ok && !p.Service().Equal(set) {
				t.Fatalf("point returned %+v, %t for %s", p, ok, set)
			}
		})
	}
}

func TestRuleSamplesRespectFamilyAndScope(t *testing.T) {
	t.Parallel()
	cfg := &firemon.Config{
		Vendor:    firemon.VendorPaloAlto,
		Zones:     []firemon.Zone{{Name: "a"}, {Name: "middle"}, {Name: "b"}},
		Semantics: firemon.Semantics{IntrazoneAction: firemon.ActionDeny, InterzoneAction: firemon.ActionDeny},
		Rules: []firemon.SecurityRuleSpec{{ID: "cross", Action: firemon.ActionPermit, Scope: firemon.ZoneScopeInter,
			ServiceEntries: []firemon.ServiceEntry{
				firemon.PortEntry(traffic.ProtocolICMP, traffic.ICMPRange(3, 4, 4)),
				firemon.PortEntry(traffic.ProtocolICMPv6, traffic.ICMPRange(128, 0, 0)),
			}},
			{ID: "common", Action: firemon.ActionPermit, Scope: firemon.ZoneScopeIntra, From: []string{"a", "middle"}, To: []string{"middle", "b"}},
			{ID: "impossible", Action: firemon.ActionDeny, Scope: firemon.ZoneScopeInter, From: []string{"a"}, To: []string{"a"}},
		},
	}
	fw := compileSample(t, cfg)
	zones := zoneNames(fw)
	var v4, v6 bool
	for _, p := range boundaryPackets(fw.Rules()[0], zones) {
		if p.Src.Is4() != p.Dst.Is4() || p.From == p.To || p.Protocol == traffic.ProtocolICMP && !p.Src.Is4() || p.Protocol == traffic.ProtocolICMPv6 && !p.Src.Is6() {
			t.Fatalf("incompatible sample %+v", p)
		}
		if oracle.Decide(fw, p, at).Rule == fw.Rules()[0] {
			v4 = v4 || p.Src.Is4()
			v6 = v6 || p.Src.Is6()
		}
	}
	if !v4 || !v6 {
		t.Errorf("interzone match IPv4=%t IPv6=%t", v4, v6)
	}
	packets := boundaryPackets(fw.Rules()[1], zones)
	if len(packets) == 0 || packets[0].From != "middle" || packets[0].To != "middle" {
		t.Fatalf("missing the common zone: %v", packets)
	}
	if len(boundaryPackets(fw.Rules()[2], zones)) != 0 {
		t.Error("an impossible zone pair generated a comparison")
	}
}

func TestServiceAndAddressBounds(t *testing.T) {
	t.Parallel()
	s, err := traffic.ParseServiceSet("tcp/80-81<-100-110,udp/53-55<-220-230")
	if err != nil {
		t.Fatal(err)
	}
	got := serviceEdges(s)
	for _, want := range []svcPoint{{traffic.ProtocolTCP, 99, 80}, {traffic.ProtocolTCP, 110, 80}, {traffic.ProtocolTCP, 111, 80},
		{traffic.ProtocolUDP, 220, 53}, {traffic.ProtocolUDP, 220, 55}, {traffic.ProtocolUDP, 230, 53}} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %+v in %v", want, got)
		}
	}
	addresses, err := traffic.ParseAddressSet("192.0.2.0/28,198.51.100.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(edges(addresses), netip.MustParseAddr("198.51.100.0")) {
		t.Error("missing the start of the last address range")
	}
}

func TestAlternativeIngressConflict(t *testing.T) {
	t.Parallel()
	fw := compileSample(t, &firemon.Config{
		Vendor:         firemon.VendorHillstone,
		Semantics:      firemon.Semantics{DefaultVirtualRouter: "vr", InterzoneAction: firemon.ActionDeny},
		VirtualRouters: []firemon.VirtualRouter{{Name: "vr"}},
		Zones:          []firemon.Zone{{Name: "in", Mode: firemon.ZoneModeLayer2}, {Name: "out"}, {Name: "other"}},
		Interfaces: []firemon.Interface{
			{Name: "lan1", Zone: "in", VirtualRouter: "vr"}, {Name: "lan2", Zone: "in", VirtualRouter: "vr"},
			{Name: "wan", Zone: "out", VirtualRouter: "vr"}, {Name: "bypass", Zone: "other", VirtualRouter: "vr"},
		},
		PolicyBindings: []firemon.PolicyBinding{{Policy: "redirect", Interface: "lan1"}},
		PolicyRoutes:   []firemon.PolicyRoute{{ID: "1", Policy: "redirect", VirtualRouter: "vr", Interface: "bypass"}},
		Rules:          []firemon.SecurityRuleSpec{{ID: "one", Action: firemon.ActionPermit, From: []string{"in"}, To: []string{"out"}}},
	})
	p := oracle.Packet{Src: netip.MustParseAddr("192.0.2.1"), Dst: netip.MustParseAddr("198.51.100.5"),
		From: "in", To: "out", Protocol: traffic.ProtocolTCP, SrcPort: 49152, DstPort: 443}
	engine := query.New(fw, query.Options{})
	res, err := engine.Query(query.Request{Src: host(p.Src), Dst: host(p.Dst), Service: p.Service(), FromZone: p.From, ToZone: p.To, At: at, Strict: true})
	if err != nil || len(res.Paths) != 2 || res.Verdict != query.VerdictIndeterminate {
		t.Fatalf("expected opposite outcomes for two interfaces: %+v, %v", res, err)
	}
	if got := compare(fw, engine, fw.Rules()[0], p); got.failure != "" || got.skip != "" || !got.conflict {
		t.Fatalf("conflicting ingress: %+v", got)
	}
	res.Paths[0].Decisions[0].PathConflict = false
	if got := checkPacket(fw, fw.Rules()[0], p, res); got.failure == "" {
		t.Error("lost conflict marker was accepted")
	}
	res.Paths[0].Decisions[0].PathConflict = true
	res.Verdict = query.VerdictPartial
	if got := checkPacket(fw, fw.Rules()[0], p, res); got.failure == "" {
		t.Error("a single conflicted packet was accepted as partial")
	}
}

func TestOracleSampleCoverage(t *testing.T) {
	t.Parallel()
	fw := compileSample(t, &firemon.Config{
		Vendor:    firemon.VendorHillstone,
		Zones:     []firemon.Zone{{Name: "a"}, {Name: "b"}},
		Semantics: firemon.Semantics{InterzoneAction: firemon.ActionDeny, IntrazoneAction: firemon.ActionDeny},
		Rules: []firemon.SecurityRuleSpec{
			{ID: "v4", Action: firemon.ActionPermit, Scope: firemon.ZoneScopeInter, ServiceEntries: []firemon.ServiceEntry{firemon.PortEntry(traffic.ProtocolICMP, traffic.ICMPRange(3, 4, 4))}},
			{ID: "v6", Action: firemon.ActionPermit, Scope: firemon.ZoneScopeInter, ServiceEntries: []firemon.ServiceEntry{firemon.PortEntry(traffic.ProtocolICMPv6, traffic.ICMPRange(128, 0, 0))}},
			{ID: "ip", Action: firemon.ActionPermit, Scope: firemon.ZoneScopeInter, ServiceEntries: []firemon.ServiceEntry{{Protocol: 47}}},
			{ID: "shadowed", Action: firemon.ActionDeny, Scope: firemon.ZoneScopeInter, ServiceEntries: []firemon.ServiceEntry{{Protocol: 47}}},
			{ID: "missing-zone", Action: firemon.ActionPermit, From: []string{"unknown"}},
		},
	})
	s := crossCheck(fw, 10)
	if s.agreed == 0 || s.packets != s.agreed+s.skipped || len(s.mismatches) > 0 ||
		s.coverage["agreed_ipv4"] == 0 || s.coverage["agreed_ipv6"] == 0 || s.coverage["agreed_portless"] == 0 ||
		s.coverage["agreed_icmp"] == 0 || s.coverage["rules_reached"] != 3 ||
		s.coverage["skipped_unknown_zone"] == 0 || s.skipped != s.coverage["skipped_unknown_zone"] {
		t.Fatalf("coverage: %+v", s)
	}
}

func TestInferencePerViewCoverage(t *testing.T) {
	t.Parallel()
	counts := corpusCounts{}
	cfg := &firemon.Config{Vendor: firemon.VendorHillstone, Zones: []firemon.Zone{{Name: "in"}, {Name: "out"}},
		Rules: []firemon.SecurityRuleSpec{
			{ID: "user", Action: firemon.ActionDeny, Conditions: []firemon.Condition{firemon.Criterion(firemon.ConditionUser, "user ops", "ops")}},
			{ID: "allow", Action: firemon.ActionPermit},
		}}
	fw := compileSample(t, cfg)
	if !checkInference(fw, counts) || counts["probes"] == 0 || counts["probe_refined_allowed"] == 0 || counts["probe_missing_premise"] != 0 {
		t.Fatalf("expected a recorded user premise: %v", counts)
	}
	engine := query.New(fw, query.Options{})
	req := query.Request{Src: host(netip.MustParseAddr("192.0.2.7")), Dst: host(netip.MustParseAddr("198.51.100.5")),
		Service: traffic.PortService(traffic.ProtocolTCP, traffic.Port(443)), FromZone: "in", ToZone: "out", At: at}
	inferred, err := engine.Query(req)
	if err != nil {
		t.Fatal(err)
	}
	req.Strict = true
	strict, err := engine.Query(req)
	if err != nil {
		t.Fatal(err)
	}
	if !premisesCover(strict, inferred) {
		t.Fatal("missing user premise")
	}
	inferred.Paths[0].Ingress = "another"
	if premisesCover(strict, inferred) {
		t.Fatal("unrelated ingress justified allowance")
	}
	inferred.Paths[0].Ingress = strict.Paths[0].Ingress
	inferred.Paths[0].Decisions[0].Space = traffic.NewRegion(traffic.Space{Src: req.Src, Dst: req.Dst, Service: traffic.PortService(traffic.ProtocolTCP, traffic.Port(80))})
	if premisesCover(strict, inferred) {
		t.Fatal("unrelated service justified allowance")
	}
	cfg.Rules = []firemon.SecurityRuleSpec{{ID: "impossible", Action: firemon.ActionDeny, Scope: firemon.ZoneScopeInter, From: []string{"in"}, To: []string{"in"}}}
	if checkInference(compileSample(t, cfg), counts) || counts["inference_uncovered"] != 1 {
		t.Fatalf("prior success masked zero probes: %v", counts)
	}
	cfg.Rules = nil
	if !checkInference(compileSample(t, cfg), counts) || counts["inference_not_applicable"] != 1 {
		t.Fatalf("expected an explicit skip for an empty table: %v", counts)
	}
}

func TestNATRoundTripCoverage(t *testing.T) {
	t.Parallel()
	counts := corpusCounts{}
	addr := func(s string) firemon.AddressRef {
		return firemon.InlineAddress(firemon.PrefixEntry(netip.MustParsePrefix(s)))
	}
	cfg := &firemon.Config{Vendor: firemon.VendorHillstone,
		Services: []firemon.Service{{Name: "https", Entries: []firemon.ServiceEntry{firemon.PortEntry(traffic.ProtocolTCP, traffic.Port(443))}}},
		NATRules: []firemon.NATRuleSpec{
			{ID: "source", TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{addr("192.0.2.5/32")}}},
			{ID: "no", TranslatedDestination: firemon.Translation{Mode: firemon.TranslationModeNone}},
			{ID: "off", Disabled: true, TranslatedDestination: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{addr("192.0.2.5/32")}}},
			{ID: "many", TranslatedDestination: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{addr("192.0.2.0/24")}}},
			{ID: "unknown", TranslatedDestination: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{firemon.NamedAddress("missing")}}},
			{ID: "https", Destination: []firemon.AddressRef{addr("198.51.100.9/32")}, Services: []string{"https"}, TranslatedDestination: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{addr("192.0.2.5/32")}, Port: 8443}},
		}}
	if failures := natRoundTrip(compileSample(t, cfg), counts); len(failures) != 0 {
		t.Fatal(failures)
	}
	for _, key := range []string{"nat_entries", "nat_skipped_exempt", "nat_skipped_disabled", "nat_skipped_undecidable", "nat_skipped_nonhost", "nat_skipped_source_only", "nat_port_translations"} {
		if counts[key] != 1 {
			t.Fatalf("expected one %s: %v", key, counts)
		}
	}
	cfg.NATRules = cfg.NATRules[:5]
	natRoundTrip(compileSample(t, cfg), counts)
	cfg.NATRules = cfg.NATRules[:3]
	natRoundTrip(compileSample(t, cfg), counts)
	if counts["nat_uncovered"] != 1 || counts["nat_not_applicable"] != 1 {
		t.Fatalf("ineligible and unsupported NAT tables mixed: %v", counts)
	}
}
