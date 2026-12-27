package firemon_test

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

func mustPrefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func TestSecurityRule_ZeroValue(t *testing.T) {
	t.Parallel()
	var r firemon.SecurityRule
	now := time.Unix(1, 0)
	if !r.Ignored() || r.ActiveAt(now) || !r.InactiveAt(now) || r.ExpiredAt(now) {
		t.Fatal("an uncompiled rule must be inactive")
	}
	if r.ID() != "" || r.Spec().ID != "" || r.Action() != firemon.ActionUnset || r.Scheduled() {
		t.Fatal("an uncompiled rule has no definition")
	}
}

func sampleConfig() *firemon.Config {
	return &firemon.Config{
		Vendor:         firemon.VendorHillstone,
		Hostname:       "fw1",
		Semantics:      firemon.Semantics{InterzoneAction: firemon.ActionDeny, IntrazoneAction: firemon.ActionDeny, DefaultVirtualRouter: "trust-vr"},
		VirtualRouters: []firemon.VirtualRouter{{Name: "trust-vr"}},
		Zones:          []firemon.Zone{{Name: "trust", VirtualRouter: "trust-vr"}, {Name: "untrust", VirtualRouter: "trust-vr"}},
		Interfaces: []firemon.Interface{
			{Name: "eth0/0", Zone: "untrust", VirtualRouter: "trust-vr", Addresses: []netip.Prefix{mustPrefix("203.0.113.2/30")}},
			{Name: "eth0/1", Zone: "trust", VirtualRouter: "trust-vr", Addresses: []netip.Prefix{mustPrefix("10.0.0.1/24")}},
		},
		Routes: []firemon.Route{
			{VirtualRouter: "trust-vr", Destination: mustPrefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("203.0.113.1")},
			{VirtualRouter: "trust-vr", Destination: mustPrefix("10.0.0.0/8"), NextHop: netip.MustParseAddr("10.0.0.254")},
		},
		Addresses: []firemon.Address{
			{Name: "web", Entries: []firemon.AddressEntry{firemon.HostEntry(netip.MustParseAddr("10.0.0.10"))}},
			{Name: "lan", Entries: []firemon.AddressEntry{firemon.PrefixEntry(mustPrefix("10.0.0.0/16")), {Kind: firemon.AddressKindPrefix, Prefix: mustPrefix("10.0.9.0/24"), Exclude: true}}},
			{Name: "cdn", Entries: []firemon.AddressEntry{firemon.FQDNEntry("*.example.com")}},
		},
		AddressGroups: []firemon.AddressGroup{
			{Name: "loop-a", Members: []string{"loop-b"}},
			{Name: "loop-b", Members: []string{"loop-a"}},
		},
		Services: []firemon.Service{
			{Name: "HTTPS", Entries: []firemon.ServiceEntry{firemon.PortEntry(traffic.ProtocolTCP, traffic.Port(443))}, Predefined: true},
		},
		Schedules: []firemon.Schedule{{Name: "q4", Windows: []firemon.TimeWindow{{
			Start: time.Date(2026, 10, 1, 0, 0, 0, 0, time.UTC), End: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		}}}},
		Rules: []firemon.SecurityRuleSpec{
			{ID: "1", From: []string{"untrust"}, To: []string{"trust"}, Destination: []firemon.AddressRef{firemon.NamedAddress("web")}, Services: []string{"HTTPS"}, Action: firemon.ActionPermit},
			{ID: "2", Source: []firemon.AddressRef{firemon.NamedAddress("cdn")}, Action: firemon.ActionPermit},
			{ID: "3", Source: []firemon.AddressRef{firemon.NamedAddress("loop-a")}, Action: firemon.ActionDeny},
			{ID: "4", Source: []firemon.AddressRef{firemon.NamedAddress("lan")}, Schedule: "q4", Action: firemon.ActionPermit},
		},
		StaticMappings: []firemon.StaticMappingSpec{{
			ID: "1", Real: firemon.InlineAddress(firemon.RangeEntry(netip.MustParseAddr("10.0.0.10"), netip.MustParseAddr("10.0.0.13"))),
			Mapped: firemon.InlineAddress(firemon.PrefixEntry(mustPrefix("198.51.100.4/30"))),
		}},
	}
}

func TestCompile(t *testing.T) {
	t.Parallel()
	fw, err := firemon.Compile(sampleConfig())
	if err != nil {
		t.Fatal(err)
	}
	rules := fw.Rules()
	if !rules[0].Decidable() || rules[0].Match().String() != "any -> 10.0.0.10 tcp/443" {
		t.Errorf("rule 1: %s %v", rules[0].Match(), rules[0].Issues())
	}
	if rules[1].Decidable() || rules[2].Decidable() {
		t.Errorf("fqdn and cycle rules must be undecidable: %v / %v", rules[1].Issues(), rules[2].Issues())
	}
	if got := rules[3].Match().Src.String(); got != "10.0.0.0-10.0.8.255,10.0.10.0-10.0.255.255" {
		t.Errorf("exclude: got %s", got)
	}
	if !rules[3].ActiveAt(time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC)) || rules[3].ActiveAt(time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)) {
		t.Error("schedule window not honoured")
	}
	if !rules[0].Applies("untrust", "trust") || rules[0].Applies("trust", "untrust") {
		t.Error("zone pair not honoured")
	}
	names := []string{}
	for name := range fw.Addresses() {
		names = append(names, name)
	}
	if want := []string{"lan", "web"}; !slices.Equal(names, want) {
		t.Errorf("exact addresses: got %v, want %v", names, want)
	}
}

func TestRoutingTable_Lookup(t *testing.T) {
	t.Parallel()
	fw, err := firemon.Compile(sampleConfig())
	if err != nil {
		t.Fatal(err)
	}
	table, ok := fw.RoutingTable("trust-vr")
	if !ok {
		t.Fatal("missing table")
	}
	dst, _ := traffic.ParseAddressSet("10.0.0.5, 10.9.0.0/16, 203.0.113.208")
	egress, unrouted := table.Lookup(dst)
	got := map[string]string{}
	for _, e := range egress {
		got[e.Addresses.String()] = e.Interface + "/" + e.Zone
	}
	want := map[string]string{"10.0.0.5": "eth0/1/trust", "10.9.0.0/16": "eth0/1/trust", "203.0.113.208": "eth0/0/untrust"}
	if len(got) != len(want) || !unrouted.IsEmpty() {
		t.Fatalf("got %v unrouted %s", got, unrouted)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q want %q", k, got[k], v)
		}
	}
}

func TestRoutingTable_LookupOwnsRouteObjects(t *testing.T) {
	t.Parallel()
	cfg := sampleConfig()
	cfg.Routes[0].Objects = []string{"gateway"}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	table, _ := fw.RoutingTable("trust-vr")
	dst, _ := traffic.ParseAddressSet("203.0.113.208")
	for range 3 {
		exits, _ := table.Lookup(dst)
		if len(exits) != 1 || !slices.Equal(exits[0].Route.Objects, []string{"gateway"}) {
			t.Fatalf("a previous caller changed the route cache: %+v", exits)
		}
		exits[0].Route.Objects[0] = "changed"
	}
	rebuilt, err := firemon.Compile(fw.Config())
	if err != nil || rebuilt.Fingerprint() != fw.Fingerprint() {
		t.Fatal("route lookup changed the compiled model")
	}
}

func TestStaticMapping(t *testing.T) {
	t.Parallel()
	fw, err := firemon.Compile(sampleConfig())
	if err != nil {
		t.Fatal(err)
	}
	m := fw.StaticMappings()[0]
	if !m.Enabled() {
		t.Fatal(m.Issues())
	}
	in, _ := traffic.ParseAddressSet("10.0.0.11-10.0.0.12")
	if got := m.ToMapped(in).String(); got != "198.51.100.5-198.51.100.6" {
		t.Errorf("ToMapped: %s", got)
	}
	if got := m.ToReal(m.ToMapped(in)); !got.Equal(in) {
		t.Errorf("ToReal: %s", got)
	}
}

func TestConfig_CloneIsDeep(t *testing.T) {
	t.Parallel()
	cfg := sampleConfig()
	cfg.ApplicationGroups = map[string][]string{"web": {"https"}}
	cfg.Source = map[string][]string{"rule:1": {"original"}}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := cfg.Clone()
	c.Rules[0].Services[0] = "changed"
	c.Addresses[0].Entries[0] = firemon.FQDNEntry("x")
	c.ApplicationGroups["web"][0] = "different"
	c.Source["rule:1"][0] = "different"
	if cfg.ApplicationGroups["web"][0] != "https" || cfg.Source["rule:1"][0] != "original" {
		t.Fatal("clone shares an application group or source line")
	}
	cfg.ApplicationGroups["web"][0] = "changed-input"
	cfg.Source["rule:1"][0] = "changed-input"
	editable := fw.Config()
	editable.ApplicationGroups["web"][0] = "changed-copy"
	editable.Source["rule:1"][0] = "changed-copy"
	members, ok := fw.ApplicationGroupMembers("web")
	if !ok || !slices.Equal(members, []string{"https"}) {
		t.Fatalf("group members = %v, %t", members, ok)
	}
	members[0] = "changed-view"
	members, _ = fw.ApplicationGroupMembers("web")
	copied := fw.Config()
	again, err := firemon.Compile(copied)
	if err != nil || again.Fingerprint() != fw.Fingerprint() || copied.Source["rule:1"][0] != "original" || !slices.Equal(members, []string{"https"}) {
		t.Fatalf("compiled configuration changed after editing a copy: %v", err)
	}
	if cfg.Rules[0].Services[0] != "HTTPS" || cfg.Addresses[0].Entries[0].Kind != firemon.AddressKindPrefix {
		t.Fatal("clone shares memory with the original")
	}
}

func TestNATNativeTablePositions(t *testing.T) {
	t.Parallel()
	cfg := sampleConfig()
	translation := firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{firemon.NamedAddress("web")}}
	cfg.NATRules = []firemon.NATRuleSpec{
		{ID: "pair", Precedence: 40, VirtualRouter: "a", TranslatedSource: translation},
		{ID: "disabled", Precedence: 10, VirtualRouter: "b", TranslatedSource: translation, Disabled: true},
		{ID: "publish", Precedence: 25, VirtualRouter: "a", TranslatedDestination: translation},
		{ID: "egress", Precedence: 50, VirtualRouter: "a", TranslatedSource: translation},
	}
	m := cfg.StaticMappings[0]
	m.ID, m.Precedence, m.VirtualRouter = "standalone", 20, "a"
	reverse := m
	reverse.ID, reverse.Precedence, reverse.InboundOnly = "pair", 40, true
	cfg.StaticMappings = []firemon.StaticMappingSpec{m, reverse}
	for _, test := range []struct {
		order     firemon.NATOrder
		positions [6]int // four dynamic, two static, in their declaration order
	}{
		{firemon.NATOrderSeparate, [6]int{1, 1, 1, 2, 1, 2}},
		{firemon.NATOrderSingle, [6]int{4, 1, 3, 5, 2, 4}},
	} {
		cfg.Semantics.NATOrder = test.order
		fw, err := firemon.Compile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		d, s := fw.NATRules(), fw.StaticMappings()
		got := [6]int{d[0].RuleNumber(), d[1].RuleNumber(), d[2].RuleNumber(), d[3].RuleNumber(), s[0].RuleNumber(), s[1].RuleNumber()}
		if got != test.positions {
			t.Errorf("%s physical positions %v, want %v", test.order, got, test.positions)
		}
	}
}

func TestCompileRejectsEmptyApplicationCondition(t *testing.T) {
	t.Parallel()
	for _, malformed := range []firemon.Condition{firemon.ApplicationCondition(), firemon.ApplicationCondition("ssh", " "), firemon.Criterion(firemon.ConditionApplication, "unknown")} {
		cfg := sampleConfig()
		cfg.Rules = []firemon.SecurityRuleSpec{{ID: "allow", Action: firemon.ActionPermit, Conditions: []firemon.Condition{malformed}}}
		if _, err := firemon.Compile(cfg); !errors.Is(err, firemon.ErrInvalidConfig) {
			t.Errorf("missing application accepted as unconstrained: %+v, %v", malformed, err)
		}
		cfg.Rules[0].Conditions = firemon.WithApplications(cfg.Rules[0].Conditions, nil)
		if _, err := firemon.Compile(cfg); err != nil {
			t.Fatalf("deliberate removal of an application condition: %v", err)
		}
	}
}

func TestConditionKindsImmutable(t *testing.T) {
	t.Parallel()
	kinds := firemon.ConditionKinds()
	kinds[0] = firemon.IssueKindObject
	if firemon.IssueKindObject.Conditional() || !firemon.IssueKindApplication.Conditional() {
		t.Fatal("caller mutated global query criteria")
	}
}

func TestHostEntryDoesNotDiscardScope(t *testing.T) {
	t.Parallel()
	ip := netip.MustParseAddr("2001:db8::5%ethernet1")
	if set, ok := firemon.HostEntry(ip).Set(); ok || !set.IsEmpty() {
		t.Fatalf("scoped address became a global policy host: %s", set)
	}
	if set, ok := firemon.HostEntry(ip.WithZone("")).Set(); !ok || !set.Contains(ip.WithZone("")) {
		t.Fatalf("unscoped host was lost: %s", set)
	}
}
