package paloalto_test

import (
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
	"github.com/gatework/firemon/vendors/paloalto"
)

func compileSet(t *testing.T, text string) (*firemon.Config, *firemon.Firewall) {
	t.Helper()
	cfg, err := paloalto.New(paloalto.Options{}).Parse(text)
	if err != nil {
		t.Fatal(err)
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return cfg, fw
}

func TestUnknownSecurityCriterionIsNotAnUnconditionalPermit(t *testing.T) {
	t.Parallel()
	for _, attr := range []string{
		"source-device unknown-group", "rule-type unknown", "unknown-attribute value",
		"source-user", "service", "source", "disabled invalid", "negate-source invalid", "negate-destination invalid",
	} {
		t.Run(attr, func(t *testing.T) {
			t.Parallel()
			_, fw := compileSet(t, "set rulebase security rules allow action allow\nset rulebase security rules allow "+attr+"\n")
			if rule, ok := fw.Rule("allow"); !ok || rule.Decidable() || rule.Conditional() {
				t.Fatalf("unknown attribute ignored or settled as a premise: %+v", rule)
			}
		})
	}
	_, fw := compileSet(t, "set rulebase security rules r action allow\nset rulebase security rules r rule-type universal\nset rulebase security rules r tag test\n")
	if rule, ok := fw.Rule("r"); !ok || !rule.Decidable() {
		t.Fatalf("known metadata must not affect matching: %+v", rule)
	}
}

func TestHb_RuleTypeRestrictsZonePairs(t *testing.T) {
	t.Parallel()
	_, fw := compileSet(t, `set zone a network layer3 ethernet1/1
set zone b network layer3 ethernet1/2
set rulebase security rules inter from [ a b ]
set rulebase security rules inter to [ a b ]
set rulebase security rules inter rule-type interzone
set rulebase security rules inter action allow
set rulebase security rules intra from [ a b ]
set rulebase security rules intra rule-type intrazone
set rulebase security rules intra action allow
`)
	inter, _ := fw.Rule("inter")
	intra, _ := fw.Rule("intra")
	switch {
	case inter.Applies("a", "a") || !inter.Applies("a", "b"):
		t.Error("interzone rule applies only between different zones")
	case !intra.Applies("b", "b") || intra.Applies("a", "b"):
		t.Error("intrazone rule applies only within one zone")
	}
}

func TestVsysShadowsShared(t *testing.T) {
	t.Parallel()
	_, fw := compileSet(t, `set shared address web ip-netmask 10.0.0.1
set address web ip-netmask 10.0.0.2
set shared address web description late-shared
`)
	if got, _ := fw.Address("web"); got.String() != "10.0.0.2" {
		t.Fatalf("vsys object must shadow the shared one, got %s", got)
	}
}

func TestHc_InvalidValueMakesObjectUnresolvable(t *testing.T) {
	t.Parallel()
	_, fw := compileSet(t, `set address bad ip-netmask 10.0.0.300
set rulebase security rules r source bad
set rulebase security rules r action allow
`)
	if r, _ := fw.Rule("r"); r.Decidable() {
		t.Fatal("an address with an invalid value cannot be exact")
	}
}

func TestV2_InterfaceAddressIsTheHost(t *testing.T) {
	t.Parallel()
	cfg, _ := compileSet(t, `set rulebase nat rules out from inside to outside source any destination any service any
set rulebase nat rules out source-translation dynamic-ip-and-port interface-address interface ethernet1/2
set rulebase nat rules out source-translation dynamic-ip-and-port interface-address ip 198.51.100.146/28
`)
	got := cfg.NATRules[0].TranslatedSource.Addresses
	if len(got) != 1 || got[0].Entry.Prefix.String() != "198.51.100.146/32" {
		t.Fatalf("interface address %+v", got)
	}
}

// TestNAT_InterfaceAddressObjectIsHost: the interface address may name an
// address object written with the interface mask; it is still one host.
func TestNAT_InterfaceAddressObjectIsHost(t *testing.T) {
	t.Parallel()
	cfg, fw := compileSet(t, `set address wan-ip ip-netmask 198.51.100.146/28
set rulebase nat rules out from inside to outside source any destination any service any
set rulebase nat rules out source-translation dynamic-ip-and-port interface-address interface ethernet1/2
set rulebase nat rules out source-translation dynamic-ip-and-port interface-address ip wan-ip
`)
	got := cfg.NATRules[0].TranslatedSource.Addresses
	if len(got) != 1 || !got[0].IsInline() || got[0].Entry.Prefix.String() != "198.51.100.146/32" {
		t.Fatalf("interface address %+v", got)
	}
	if lines := fw.NATObjectSource(fw.NATRules()[0], nil); !slices.Equal(lines, []string{"set address wan-ip ip-netmask 198.51.100.146/28"}) {
		t.Fatalf("missing native interface address definition: %v", lines)
	}
}

// TestRouting_LogicalRouterAndDroppedRoutes: the Advanced Routing Engine
// form is a routing context like a virtual router; routes that do not
// forward, or whose next hop is a name, are left out and reported.
func TestRouting_LogicalRouterAndDroppedRoutes(t *testing.T) {
	t.Parallel()
	cfg, _ := compileSet(t, `set network interface ethernet ethernet1/1 layer3 ip 192.0.2.2/24
set network logical-router lr1 vrf default interface [ ethernet1/1 ]
set network logical-router lr1 vrf default routing-table ip static-route def destination 0.0.0.0/0
set network logical-router lr1 vrf default routing-table ip static-route def nexthop ip-address 192.0.2.1
set network logical-router lr1 vrf blue routing-table ip static-route b destination 10.9.0.0/16
set network logical-router lr1 vrf blue routing-table ip static-route b nexthop ip-address 192.0.2.9
set network logical-router lr1 vrf default routing-table ip static-route quiet destination 10.8.0.0/16
set network logical-router lr1 vrf default routing-table ip static-route quiet nexthop ip-address 192.0.2.1
set network logical-router lr1 vrf default routing-table ip static-route quiet route-table no-install
set network logical-router lr1 vrf default routing-table ip static-route named destination 10.7.0.0/16
set network logical-router lr1 vrf default routing-table ip static-route named nexthop fqdn gw.example.com
set network logical-router lr1 vrf default routing-table ip static-route named interface ethernet1/1
`)
	var got []string
	for _, r := range cfg.Routes {
		got = append(got, r.VirtualRouter+" "+r.Destination.String())
	}
	if !slices.Equal(got, []string{"lr1 0.0.0.0/0", "lr1/blue 10.9.0.0/16"}) {
		t.Fatalf("routes %v", got)
	}
	if cfg.Interfaces[0].VirtualRouter != "lr1" || len(cfg.Diagnostics) != 2 {
		t.Fatalf("interface %+v diagnostics %+v", cfg.Interfaces[0], cfg.Diagnostics)
	}
}

// TestNAT_UnmodelledTranslationsAreUndecidable: NAT64, NPTv6 and source
// translation fallback are not in the model; such rules stay undecidable.
func TestNAT_UnmodelledTranslationsAreUndecidable(t *testing.T) {
	t.Parallel()
	_, fw := compileSet(t, `set rulebase nat rules six from inside to outside source any destination any service any
set rulebase nat rules six nat-type nat64
set rulebase nat rules fb from inside to outside source any destination any service any
set rulebase nat rules fb source-translation dynamic-ip-and-port translated-address 203.0.113.5 fallback translated-address 203.0.113.6
`)
	for _, r := range fw.NATRules() {
		if r.Decidable() {
			t.Errorf("nat rule %s is decidable", r.Spec().ID)
		}
	}
}

func TestNAT_UnreadTranslationCannotBecomeExemption(t *testing.T) {
	t.Parallel()
	const prefix = "set rulebase nat rules map "
	for _, attr := range []string{
		"source-translation", "destination-translation translated-address", "destination-translation translated-port broken",
		"destination-translation translated-port 8080", "source-translation static-ip bi-directional yes",
		"source-translation new-mode translated-address 198.51.100.5", "source-translation dynamic-ip-and-port interface-address interface",
		"source-translation static-ip translated-address 203.0.113.1\n" + prefix + "source-translation static-ip bi-directional yes",
		"service", "source", "disabled unknown", "unknown-selector value",
	} {
		t.Run(attr, func(t *testing.T) {
			t.Parallel()
			_, fw := compileSet(t, prefix+"from any\n"+prefix+attr+"\n")
			gaps := fw.EvaluationGaps()
			if len(gaps) == 0 || gaps[0].Impact != firemon.DiagnosticForwarding {
				t.Errorf("unread translation did not block evaluation: %v", gaps)
			}
			rules := fw.NATRules()
			if len(rules) != 1 || rules[0].Decidable() || rules[0].Exempts() {
				t.Error("an unread mapping must remain undecidable and cannot be an exemption")
			}
		})
	}
	_, fw := compileSet(t, prefix+"from any\n"+prefix+"service any\n"+prefix+"tag example\n")
	if len(fw.EvaluationGaps()) != 0 || len(fw.NATRules()) != 1 || !fw.NATRules()[0].Decidable() || !fw.NATRules()[0].Exempts() {
		t.Fatal("a plain exemption should stay decidable")
	}
}

func TestNAT_InterfaceWithExplicitHost(t *testing.T) {
	t.Parallel()
	_, fw := compileSet(t, "set rulebase nat rules out source-translation dynamic-ip-and-port interface-address interface ethernet1/2 ip 198.51.100.146/28\n")
	r := fw.NATRules()[0]
	if len(fw.EvaluationGaps()) != 0 || !r.Decidable() || r.Spec().TranslatedSource.Interface != "ethernet1/2" ||
		r.Translated(firemon.NATKindSource).String() != "198.51.100.146" {
		t.Fatalf("interface selector and address were not preserved: %+v, %v", r.Spec(), r.Issues())
	}
}

func equalJSON(t *testing.T, a, b any) bool {
	t.Helper()
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	return string(x) == string(y)
}

func TestPBF_ParsedAndItsObjectsUsed(t *testing.T) {
	t.Parallel()
	cfg, fw := compileSet(t, `set address intranet ip-netmask 10.0.0.0/8
set address qos-host ip-netmask 192.0.2.9
set zone trust network layer3 ethernet1/2
set network interface ethernet ethernet1/2 layer3 ip 10.0.0.1/24
set network interface ethernet ethernet1/3 layer3 ip 198.51.100.2/24
set network virtual-router default interface [ ethernet1/2 ethernet1/3 ]
set rulebase pbf rules out-isp2 from zone trust
set rulebase pbf rules out-isp2 source any
set rulebase pbf rules out-isp2 destination intranet
set rulebase pbf rules out-isp2 negate-destination yes
set rulebase pbf rules out-isp2 service any
set rulebase pbf rules out-isp2 action forward egress-interface ethernet1/3
set rulebase pbf rules out-isp2 action forward nexthop ip-address 198.51.100.1
set rulebase qos rules shape destination qos-host
`)
	if len(cfg.PolicyRoutes) != 1 || len(cfg.PolicyBindings) != 1 || !cfg.PolicyRoutes[0].NegateDestination || cfg.PolicyRoutes[0].Interface != "ethernet1/3" {
		t.Fatalf("pbf %+v bindings %+v", cfg.PolicyRoutes, cfg.PolicyBindings)
	}
	if routes := fw.PolicyRoutesFor("trust", ""); len(routes) != 1 || routes[0].Match().Dst.Contains(netip.MustParseAddr("10.1.1.1")) {
		t.Fatal("negate-destination: traffic to the intranet is not forwarded")
	}
	if u := fw.References().Unused(); len(u) != 0 {
		t.Fatalf("pbf and qos objects are in use: %v", u)
	}
}

// TestRules_ExternalListsAndRegionsSayWhatTheyMatch: an external list or a
// region in a rule leaves it undecidable and names the kind.
func TestRules_ExternalListsAndRegionsSayWhatTheyMatch(t *testing.T) {
	t.Parallel()
	var text strings.Builder
	text.WriteString("set external-list bad-ips type ip url https://example.com/bad.txt\n")
	for _, r := range []struct{ name, src string }{{"edl", "bad-ips"}, {"geo", "CN"}} {
		for _, attr := range []string{"from any", "to any", "source " + r.src, "destination any", "service any", "application any", "action deny"} {
			text.WriteString("set rulebase security rules " + r.name + " " + attr + "\n")
		}
	}
	cfg, fw := compileSet(t, text.String())
	for i, want := range []string{"external-list bad-ips", "region CN"} {
		if got := firemon.Criteria(cfg.Rules[i].Conditions); !slices.Equal(got, []string{want}) {
			t.Errorf("rule %s unsupported %v, want %s", cfg.Rules[i].ID, got, want)
		}
	}
	for _, r := range fw.Rules() {
		if r.Decidable() {
			t.Errorf("rule %s is decidable", r.ID())
		}
	}
}

func TestWithVersion(t *testing.T) {
	t.Parallel()
	info := "hostname: pa1\nip-address: 192.0.2.1\nsw-version: 10.2.4\nmodel: PA-3220\n"
	if got := paloalto.WithVersion("set deviceconfig system hostname pa1\n", info); got != "sw-version: 10.2.4\nset deviceconfig system hostname pa1\n" {
		t.Fatalf("got %q", got)
	}
	if got := paloalto.WithVersion("set x\n", "error: unknown command\n"); got != "set x\n" {
		t.Fatalf("no version: got %q", got)
	}
}

// TestParse_VersionFromSystemInfo: "show system info" saved with the set
// output gives the software version; its other lines are not diagnosed.
func TestParse_VersionFromSystemInfo(t *testing.T) {
	t.Parallel()
	cfg, _ := compileSet(t, "hostname: pa1\nsw-version: 10.2.4\nmodel: PA-3220\nset deviceconfig system hostname pa1\n")
	if cfg.Version != "10.2.4" || len(cfg.Diagnostics) != 0 {
		t.Fatalf("version %q diagnostics %+v", cfg.Version, cfg.Diagnostics)
	}
}

// TestRule_InspectionRoundTrip: a profile group and single profiles are
// read as inspection and written back.
func TestRule_InspectionRoundTrip(t *testing.T) {
	t.Parallel()
	var text strings.Builder
	for _, attr := range []string{"from any", "to any", "source any", "destination any", "service any", "application any", "action allow",
		"profile-setting group Protect", "category adult", "source-user alice"} {
		text.WriteString("set rulebase security rules r1 " + attr + "\n")
	}
	text.WriteString("set rulebase security rules r2 profile-setting profiles vulnerability strict\n")
	cfg, _ := compileSet(t, text.String())
	if !slices.Equal(cfg.Rules[0].Inspection, []string{"group Protect"}) || !slices.Equal(cfg.Rules[1].Inspection, []string{"vulnerability strict"}) {
		t.Fatalf("inspection %v %v", cfg.Rules[0].Inspection, cfg.Rules[1].Inspection)
	}
	if got := firemon.ConditionValues(cfg.Rules[0].Conditions, firemon.ConditionURLCategory); !slices.Equal(got, []string{"adult"}) {
		t.Fatalf("url category %v", got)
	}
	if got := firemon.ConditionValues(cfg.Rules[0].Conditions, firemon.ConditionUser); !slices.Equal(got, []string{"alice"}) {
		t.Fatalf("user %v", got)
	}
	script, err := paloalto.Renderer{}.Render(&design.Plan{Changes: []design.Change{design.AddRule{Rule: cfg.Rules[0]}}, Verified: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, attr := range []string{"profile-setting group Protect", "source-user alice", "category adult"} {
		if !slices.Contains(script.Commands, "set rulebase security rules r1 "+attr) {
			t.Fatalf("commands %q", script.Commands)
		}
	}
}

func TestVirtualSystemScope(t *testing.T) {
	t.Parallel()
	const rule = "rulebase security rules web action allow"
	const shared = "set shared address common ip-netmask 192.0.2.1\nset network virtual-router default\n"
	cfg, second := compileSet(t, shared+"set vsys vsys2 "+rule)
	_, first := compileSet(t, shared+"set vsys vsys1 "+rule)
	_, flat := compileSet(t, shared+"set "+rule)
	if cfg.VirtualSystem != "vsys2" || first.Fingerprint() != flat.Fingerprint() || second.Fingerprint() == first.Fingerprint() {
		t.Fatalf("virtual-system identity: explicit %q, default aliases %t, distinct scopes %t",
			cfg.VirtualSystem, first.Fingerprint() == flat.Fingerprint(), second.Fingerprint() != first.Fingerprint())
	}
	p := paloalto.New(paloalto.Options{})
	for _, other := range []string{"set vsys vsys1 ", "set "} {
		a, b := "set vsys vsys2 "+rule, other+"rulebase security rules web action deny"
		for _, text := range []string{a + "\n" + b, b + "\n" + a} {
			if cfg, err := p.ParseContext(t.Context(), text); cfg != nil || !errors.Is(err, paloalto.ErrMultipleVirtualSystems) {
				t.Fatalf("cross-scope rules were not rejected: %v", err)
			}
		}
	}
	plan := &design.Plan{VirtualSystem: second.VirtualSystem(), Changes: []design.Change{design.AddRule{Rule: cfg.Rules[0]}}}
	if script, err := (paloalto.Renderer{}).Render(plan); err == nil || len(script.Commands)+len(script.Rollback) != 0 {
		t.Fatalf("unqualified forward or rollback commands for a non-default virtual system: %+v, %v", script, err)
	}
}

func TestIPv6InterfaceActivationAndRouteFamilies(t *testing.T) {
	t.Parallel()
	const port = "set network interface ethernet ethernet1/1 layer3 ipv6 "
	const route = "set network virtual-router default routing-table "
	cfg, _ := compileSet(t, port+"address 2001:db8::1/64 enable-on-interface yes\n"+
		port+"address 2001:db8::2/64 enable-on-interface no\n"+port+"enabled yes\n"+
		route+"ip static-route same destination 192.0.2.0/24\n"+
		route+"ipv6 static-route same destination 2001:db8:2::/64\n"+
		route+"ipv6 static-route same nexthop ipv6-address 2001:db8::2\n"+
		route+"ip static-route invalid destination 2001:db8:3::/64\n"+
		route+"ipv6 static-route invalid destination 2001:db8:4::/64\n"+
		route+"ipv6 static-route invalid nexthop ip-address 192.0.2.2")
	if len(cfg.Interfaces) != 1 || !slices.Equal(cfg.Interfaces[0].Addresses, []netip.Prefix{netip.MustParsePrefix("2001:db8::1/64")}) ||
		len(cfg.Routes) != 2 || cfg.Routes[1].NextHop.String() != "2001:db8::2" || len(cfg.Diagnostics) != 2 {
		t.Fatalf("valid interface addresses, routes and invalid families: %+v, %+v, %+v", cfg.Interfaces, cfg.Routes, cfg.Diagnostics)
	}
	cfg, _ = compileSet(t, port+"address 2001:db8::1/64 enable-on-interface yes\n"+port+"enabled no")
	if len(cfg.Interfaces) != 1 || len(cfg.Interfaces[0].Addresses) != 0 {
		t.Fatal("a disabled interface contributed connected IPv6 routes")
	}
}

func TestIPv4InIPv6PolicySelectors(t *testing.T) {
	t.Parallel()
	_, fw := compileSet(t, `set address subset ip-range ::c000:201-::c000:203
set address-group inner static [ subset ]
set address-group selected static [ inner ]
set rulebase security rules deny-group source selected
set rulebase security rules deny-group destination ::/0
set rulebase security rules deny-group action deny
set rulebase security rules other source selected
set rulebase security rules other negate-source yes
set rulebase security rules other action allow
set rulebase nat rules mapping source selected
set rulebase nat rules mapping destination ::/96
set rulebase nat rules mapping source-translation dynamic-ip-and-port translated-address subset
set rulebase pbf rules steer from zone trust
set rulebase pbf rules steer source selected
set rulebase pbf rules steer action forward egress-interface ethernet1/1
`)
	first, _ := fw.Rule("deny-group")
	rest, _ := fw.Rule("other")
	nat := fw.NATRules()[0]
	pbf := fw.PolicyRoutesFor("trust", "")[0]
	literal, _ := fw.Address("selected")
	for _, tt := range []struct {
		ip    string
		match bool
	}{
		{"192.0.2.0", false}, {"192.0.2.1", true}, {"192.0.2.3", true}, {"192.0.2.4", false},
		{"::c000:202", true}, {"2001:db8::1", false},
	} {
		ip := netip.MustParseAddr(tt.ip)
		if first.Match().Src.Contains(ip) != tt.match || rest.Match().Src.Contains(ip) == tt.match ||
			nat.Match().Src.Contains(ip) != tt.match || pbf.Match().Src.Contains(ip) != tt.match {
			t.Errorf("ACL, negation, NAT or PBF selector differs for %s", ip)
		}
	}
	client := netip.MustParseAddr("192.0.2.2")
	if !nat.Match().Dst.Contains(client) || !first.Match().Dst.Contains(client) || literal.Contains(client) || nat.Translated(firemon.NATKindSource).Contains(client) {
		t.Fatal("selector projection and literal translation addresses differ")
	}
}

func TestBidirectionalStaticNATIPv6SelectorAndLiteral(t *testing.T) {
	t.Parallel()
	_, fw := compileSet(t, `set zone trust network layer3 ethernet1/1
set zone untrust network layer3 ethernet1/2
set network virtual-router default interface [ ethernet1/1 ethernet1/2 ]
set network interface ethernet ethernet1/1 layer3 ipv6 enabled yes
set network interface ethernet ethernet1/1 layer3 ipv6 address 2001:db8:2::1/64 enable-on-interface yes
set network interface ethernet ethernet1/2 layer3 ip 198.51.100.1/24
set network interface ethernet ethernet1/2 layer3 ipv6 enabled yes
set network interface ethernet ethernet1/2 layer3 ipv6 address ::c633:6401/120 enable-on-interface yes
set rulebase nat rules pair from trust
set rulebase nat rules pair to untrust
set rulebase nat rules pair source 2001:db8:2::a
set rulebase nat rules pair source-translation static-ip translated-address ::c633:640a
set rulebase nat rules pair source-translation static-ip bi-directional yes
set rulebase security rules any action allow`)
	host := func(s string) traffic.AddressSet {
		ip := netip.MustParseAddr(s)
		return traffic.AddressRange(ip, ip)
	}
	svc := traffic.PortService(traffic.ProtocolTCP, traffic.Port(22))
	engine := query.New(fw, query.Options{})
	mapping := fw.StaticMappings()[0]
	for _, test := range []struct {
		src, dst string
		want     query.NATState
	}{
		{"198.51.100.2", "198.51.100.10", query.NATStatePossible},
		{"::c633:6402", "::c633:640a", query.NATStateActive},
	} {
		src, dst := host(test.src), host(test.dst)
		res, err := engine.Query(query.Request{Src: src, Dst: dst, Service: svc})
		if err != nil || len(res.Paths) != 1 {
			t.Fatalf("%s query: %+v, %v", test.dst, res, err)
		}
		p := res.Paths[0]
		uses := engine.NATLookupIn(dst, svc, query.NATLookupOptions{Source: src})
		i := slices.IndexFunc(uses, func(u query.NATUse) bool { return u.Static == mapping && u.Role == query.NATRoleInbound })
		if i < 0 || uses[i].State != test.want {
			t.Fatalf("%s reverse lookup: %+v", test.dst, uses)
		}
		if test.want == query.NATStatePossible {
			if res.Verdict != query.VerdictIndeterminate || !mapping.ToReal(dst).IsEmpty() || !uses[i].Translated.IsEmpty() ||
				p.DestinationNAT != nil || len(p.NATUncertain) != 1 || p.NATUncertain[0].Static != mapping {
				t.Fatalf("%s alias: verdict %v, path %+v, use %+v", test.dst, res.Verdict, p, uses[i])
			}
		} else if p.DestinationNAT == nil || p.DestinationNAT.Static != mapping || !uses[i].Translated.Equal(host("2001:db8:2::a")) {
			t.Fatalf("%s literal mapping: %+v, %+v", test.dst, p, uses[i])
		}
	}
}

func TestNATLookupStaticOffsetAndDynamicPool(t *testing.T) {
	t.Parallel()
	_, fw := compileSet(t, `set zone trust network layer3 ethernet1/1
set zone untrust network layer3 ethernet1/2
set network virtual-router default interface [ ethernet1/1 ethernet1/2 ]
set network interface ethernet ethernet1/1 layer3 ip 10.0.0.1/24
set network interface ethernet ethernet1/2 layer3 ip 198.51.100.1/24
set rulebase nat rules pair from trust
set rulebase nat rules pair to untrust
set rulebase nat rules pair source 10.0.0.16/29
set rulebase nat rules pair source-translation static-ip translated-address 198.51.100.96/29
set rulebase nat rules pair source-translation static-ip bi-directional yes
set rulebase nat rules publish from untrust
set rulebase nat rules publish to untrust
set rulebase nat rules publish destination 198.51.100.32/29
set rulebase nat rules publish destination-translation translated-address 10.0.0.64/29
set rulebase nat rules publish destination-translation translated-port 8080
set rulebase nat rules pool from trust
set rulebase nat rules pool to untrust
set rulebase nat rules pool source 10.0.0.48/29
set rulebase nat rules pool source-translation dynamic-ip-and-port translated-address 198.51.100.120/29`)
	e := query.New(fw, query.Options{})
	for _, tc := range []struct {
		ip, id          string
		role            query.NATRole
		result, initial string
	}{
		{"10.0.0.18", "pair", query.NATRoleOutbound, "198.51.100.98", "10.0.0.18"},
		{"198.51.100.98", "pair", query.NATRolePool, "198.51.100.98", "10.0.0.18"},
		{"198.51.100.98", "pair", query.NATRoleInbound, "10.0.0.18", "198.51.100.98"},
		{"10.0.0.18", "pair", query.NATRolePublished, "10.0.0.18", "198.51.100.98"},
		{"198.51.100.35", "publish", query.NATRoleInbound, "10.0.0.67", "198.51.100.35"},
		{"10.0.0.67", "publish", query.NATRolePublished, "10.0.0.67", "198.51.100.35"},
		{"10.0.0.50", "pool", query.NATRoleOutbound, "198.51.100.120/29", "10.0.0.50"},
	} {
		addr, err := traffic.ParseAddressSet(tc.ip)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, u := range e.NATLookup(addr, traffic.ServiceSet{}) {
			if u.RuleID != tc.id || u.Role != tc.role {
				continue
			}
			for _, m := range u.FirstMatches {
				first := m.Before.Src
				if u.Side == firemon.NATKindDestination {
					first = m.Before.Dst
				}
				if m.Address.String() != tc.result || first.String() != tc.initial {
					t.Errorf("%s/%s: before %s, translated %s", tc.ip, tc.role, first, m.Address)
				}
				found = true
			}
		}
		if !found {
			t.Errorf("no confirmed %s for %s", tc.role, tc.ip)
		}
	}
}

func TestUserIdentityAndHIPFirstMatch(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		criterion string
		users     []string
		strict    bool
		want      query.Verdict
	}{
		{"source-user known-user", []string{"alice"}, false, query.VerdictDenied},
		{"source-user known-user", []string{"pre-logon"}, false, query.VerdictDenied},
		{"source-user known-user", []string{"unknown"}, false, query.VerdictAllowed},
		{"source-user unknown", []string{"unknown"}, false, query.VerdictDenied},
		{"source-user unknown", nil, false, query.VerdictIndeterminate},
		{"source-user alice", []string{"known-user"}, false, query.VerdictIndeterminate},
		{"source-user known-user", []string{"alice", "unknown"}, false, query.VerdictIndeterminate},
		{"source-user known-user", nil, true, query.VerdictIndeterminate},
		{"source-hip managed", nil, true, query.VerdictIndeterminate},
		{"hip-profiles managed", nil, true, query.VerdictIndeterminate},
		{"hip-profiles managed", nil, false, query.VerdictIndeterminate},
		{"hip-profiles any", nil, true, query.VerdictDenied},
	} {
		_, fw := compileSet(t, "set zone trust network layer3 ethernet1/1\nset zone untrust network layer3 ethernet1/2\n"+
			"set rulebase security rules first "+tt.criterion+"\nset rulebase security rules first action deny\nset rulebase security rules rest action allow\n")
		src := netip.MustParseAddr("192.0.2.1")
		dst := netip.MustParseAddr("198.51.100.1")
		req := query.Request{Src: traffic.AddressRange(src, src), Dst: traffic.AddressRange(dst, dst), Service: traffic.PortService(traffic.ProtocolTCP, traffic.Port(22)), FromZone: "trust", ToZone: "untrust", Users: tt.users, Strict: tt.strict}
		got, err := query.New(fw, query.Options{}).Query(req)
		if err != nil || got.Verdict != tt.want {
			t.Errorf("%s users=%v strict=%t: got %v, want %s, err %v", tt.criterion, tt.users, tt.strict, got, tt.want, err)
		}
	}
}

func TestDesignIPv4ScopeOfIPv6Selectors(t *testing.T) {
	t.Parallel()
	_, fw := compileSet(t, `set zone trust network layer3 ethernet1/1
set zone untrust network layer3 ethernet1/2
set network virtual-router default interface [ ethernet1/1 ethernet1/2 ]
set network interface ethernet ethernet1/1 layer3 ipv6 enabled yes
set network interface ethernet ethernet1/1 layer3 ipv6 address ::c000:201/120 enable-on-interface yes
set network interface ethernet ethernet1/1 layer3 ipv6 address 2001:db8:1::1/64 enable-on-interface yes
set network interface ethernet ethernet1/2 layer3 ipv6 enabled yes
set network interface ethernet ethernet1/2 layer3 ipv6 address ::c633:6401/120 enable-on-interface yes
set network interface ethernet ethernet1/2 layer3 ipv6 address 2001:db8:2::1/64 enable-on-interface yes
`)
	planner := design.New(fw, design.Options{})
	src := netip.MustParseAddr("::c000:20a")
	dst := netip.MustParseAddr("::c633:640a")
	intent := design.Intent{Src: traffic.AddressRange(src, src), Dst: traffic.AddressRange(dst, dst), Service: traffic.PortService(traffic.ProtocolTCP, traffic.Port(22))}
	access, err := planner.Plan(intent)
	if err != nil || access.Ready() || !strings.Contains(strings.Join(access.Unknown, " "), "outside the intent") {
		t.Fatalf("out-of-scope permit: %+v, %v", access, err)
	}
	block, err := planner.PlanBlock(intent)
	if err != nil || block.Ready() || !strings.Contains(block.VerifyError, "outside the intent") {
		t.Fatalf("out-of-scope block: %+v, %v", block, err)
	}
	snat := intent
	snat.NAT = &design.NATIntent{Mode: design.NATModeSource, Address: netip.MustParseAddr("2001:db8:2::f")}
	mapping, err := planner.Plan(snat)
	if err != nil || mapping.Ready() || mapping.NAT == nil || !strings.Contains(mapping.NAT.Reason, "IPv4") {
		t.Fatalf("out-of-scope SNAT: %+v, %v", mapping, err)
	}
	dst = netip.MustParseAddr("2001:db8:2::a")
	intent.Dst = traffic.AddressRange(dst, dst)
	static := intent
	static.Src = intent.Dst
	server := netip.MustParseAddr("2001:db8:1::a")
	static.Dst = traffic.AddressRange(server, server)
	static.NAT = &design.NATIntent{Mode: design.NATModeStatic, Address: netip.MustParseAddr("::c633:640a")}
	mapping, err = planner.Plan(static)
	if err != nil || mapping.Ready() || mapping.NAT == nil || !strings.Contains(mapping.NAT.Reason, "IPv4") {
		t.Fatalf("IPv6-only client cannot constrain the reverse mapping: %+v, %v", mapping, err)
	}
	ordinary, err := planner.Plan(intent)
	if err != nil || !ordinary.Ready() {
		t.Fatalf("IPv6-only destination: %+v, %v", ordinary, err)
	}
}

func TestEscapedQuotePreservesFollowingSelectors(t *testing.T) {
	t.Parallel()
	_, fw := compileSet(t, forwardingLab+`set rulebase security rules allow action allow
set rulebase security rules allow description "memo \" here"
set rulebase security rules allow source 10.8.0.1
set rulebase security rules deny action deny
`)
	queryLab(t, query.New(fw, query.Options{}), labRequest(), query.VerdictDenied)
}

func TestUnclosedQuoteRejectsPartialPolicy(t *testing.T) {
	t.Parallel()
	_, err := paloalto.New(paloalto.Options{}).Parse(`set rulebase security rules allow action allow
set rulebase security rules allow description "unterminated
set rulebase security rules allow source 10.8.0.1
`)
	if err == nil {
		t.Fatal("accepted a truncated policy")
	}
}

func TestMissingPolicyForwardingIngressIsUnknown(t *testing.T) {
	t.Parallel()
	for _, ingress := range []string{"", "set rulebase pbf rules drop from zone missing", "set rulebase pbf rules drop from interface missing"} {
		_, fw := compileSet(t, forwardingLab+ingress+`
set rulebase pbf rules drop action discard
set rulebase security rules allow action allow
`)
		queryLab(t, query.New(fw, query.Options{}), labRequest(), query.VerdictIndeterminate)
	}
}

func TestMalformedListsCannotNarrowEarlierDeny(t *testing.T) {
	t.Parallel()
	parser := paloalto.New(paloalto.Options{})
	for _, value := range []string{"[ 10.0.0.1", "10.0.0.1 ]", "[ 10.0.0.1 [ 10.0.0.2 ] ]"} {
		_, err := parser.Parse(forwardingLab + "set rulebase security rules deny source " + value + `
set rulebase security rules deny action deny
set rulebase security rules pass action allow
`)
		if err == nil {
			t.Errorf("accepted malformed operand %q", value)
		}
	}
	cfg, _ := compileSet(t, forwardingLab+`set rulebase security rules allow description "["
set rulebase security rules allow action allow
`)
	if cfg.Rules[0].Description != "[" {
		t.Fatalf("quoted bracket treated as list syntax: %+v", cfg.Rules[0])
	}
}

func TestUncertainNATStillChecksOriginalEgress(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		selector string
		want     query.Verdict
	}{
		{"to trust", query.VerdictAllowed},
		{"to-interface ethernet1/2", query.VerdictAllowed},
		{"to dmz", query.VerdictIndeterminate},
		{"to-interface ethernet1/1", query.VerdictIndeterminate},
	} {
		t.Run(tc.selector, func(t *testing.T) {
			t.Parallel()
			_, fw := compileSet(t, forwardingLab+"set rulebase nat rules earlier "+tc.selector+`
set rulebase nat rules earlier from trust
set rulebase nat rules earlier service missing
set rulebase nat rules earlier destination-translation translated-address 172.16.0.11
set rulebase security rules pass action allow
`)
			res := queryLab(t, query.New(fw, query.Options{}), labRequest(), tc.want)
			if (len(res.Paths[0].NATUncertain) > 0) != (tc.want == query.VerdictIndeterminate) {
				t.Fatal("incorrect NAT evidence")
			}
		})
	}
}

func TestIncompleteAddressNeverSettlesAccess(t *testing.T) {
	t.Parallel()
	const zones = "set zone trust network layer3 ethernet1/1\nset zone dmz network layer3 ethernet1/2\n"
	const deny = "set rulebase security rules first destination suspect\nset rulebase security rules first action deny\nset rulebase security rules fallback action allow\n"
	const negated = "set rulebase security rules first destination suspect\nset rulebase security rules first negate-destination yes\nset rulebase security rules first action allow\n"
	sources, _ := traffic.ParseAddressSet("10.0.0.9")
	targets, _ := traffic.ParseAddressSet("192.0.2.5")
	for _, declaration := range []string{
		"set address suspect description missing",
		"set address suspect tag review",
		"set address suspect future-type something",
		"set address suspect ip-netmask 2001:db8::5%ethernet1",
		"set shared address suspect ip-netmask 192.0.2.5\nset address suspect description incomplete-local",
	} {
		for _, rules := range []string{deny, negated} {
			_, fw := compileSet(t, zones+declaration+"\n"+rules)
			engine := query.New(fw, query.Options{})
			for _, strict := range []bool{true, false} {
				got, err := engine.QueryContext(t.Context(), query.Request{FromZone: "trust", ToZone: "dmz", Src: sources, Dst: targets,
					Service: traffic.PortService(traffic.ProtocolTCP, traffic.Port(443)), Strict: strict})
				if err != nil || got.Verdict != query.VerdictIndeterminate || len(got.Paths) != 1 || len(got.Paths[0].Decisions) != 1 || len(got.Paths[0].Decisions[0].Possible) != 1 {
					t.Fatalf("declaration %q strict=%t: got %+v, err %v", declaration, strict, got, err)
				}
			}
		}
	}
	_, fw := compileSet(t, zones+"set address suspect description before-value\nset address suspect ip-netmask 192.0.2.5\n"+deny)
	if value, ok := fw.Address("suspect"); !ok || !value.Equal(targets) {
		t.Fatalf("complete declaration: %s, %t", value, ok)
	}
}
