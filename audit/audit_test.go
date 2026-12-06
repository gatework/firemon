package audit_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/audit"
	"github.com/gatework/firemon/traffic"
)

var now = time.Date(2026, 11, 17, 10, 0, 0, 0, time.UTC)

func inline(s string) []firemon.AddressRef {
	return []firemon.AddressRef{firemon.InlineAddress(firemon.PrefixEntry(netip.MustParsePrefix(s)))}
}

func rule(id string, action firemon.Action, from, to []string, src, dst string, services ...string) firemon.SecurityRuleSpec {
	r := firemon.SecurityRuleSpec{ID: id, Action: action, From: from, To: to, Services: services}
	if src != "" {
		r.Source = inline(src)
	}
	if dst != "" {
		r.Destination = inline(dst)
	}
	return r
}

func TestRun(t *testing.T) {
	t.Parallel()
	p, d := firemon.ActionPermit, firemon.ActionDeny
	trust, dmz := []string{"trust"}, []string{"dmz"}
	expired := rule("9", p, nil, nil, "10.9.0.0/16", "")
	expired.Window = firemon.TimeWindow{End: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	disabled := rule("10", p, nil, nil, "10.10.0.0/16", "")
	disabled.Disabled = true
	cfg := &firemon.Config{
		Vendor: firemon.VendorPaloAlto,
		Zones:  []firemon.Zone{{Name: "trust"}, {Name: "dmz"}},
		Addresses: []firemon.Address{
			{Name: "used", Entries: []firemon.AddressEntry{firemon.PrefixEntry(netip.MustParsePrefix("10.5.0.0/16"))}},
			{Name: "orphan", Entries: []firemon.AddressEntry{firemon.PrefixEntry(netip.MustParsePrefix("10.6.0.0/16"))}},
		},
		Services: []firemon.Service{
			{Name: "https", Entries: []firemon.ServiceEntry{firemon.PortEntry(traffic.ProtocolTCP, traffic.Port(443))}},
			{Name: "ssh", Entries: []firemon.ServiceEntry{firemon.PortEntry(traffic.ProtocolTCP, traffic.Port(22))}},
		},
		Rules: []firemon.SecurityRuleSpec{
			rule("1", p, trust, dmz, "10.0.0.0/16", "172.16.0.0/24", "https"),
			rule("2", p, trust, dmz, "10.0.1.0/24", "172.16.0.10/32", "https"), // redundant with 1
			rule("3", d, nil, nil, "10.0.2.0/24", ""),                          // reachable: other services and zones
			rule("4", d, trust, dmz, "10.0.0.0/24", "172.16.0.0/24", "https"),  // shadowed by permit 1
			rule("5", p, nil, dmz, "10.0.0.0/16", "172.16.0.0/24", "https"),    // reachable: other source zones
			rule("6", p, trust, dmz, "10.0.0.0/16", "172.16.0.0/24"),           // reachable: other services
			{ID: "7", Action: p, Source: []firemon.AddressRef{firemon.NamedAddress("used")}},
			{ID: "8", Action: p}, // permit any
			expired, disabled,
		},
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r := audit.Run(fw, audit.Options{Now: func() time.Time { return now }})
	want := map[audit.Kind][]string{
		audit.KindRedundant:     {"2"},
		audit.KindShadowed:      {"4"},
		audit.KindPermitAny:     {"8"},
		audit.KindExpired:       {"9"},
		audit.KindDisabled:      {"10"},
		audit.KindUnusedAddress: {"orphan"},
		audit.KindUnusedService: {"ssh"},
	}
	for kind, ids := range want {
		var got []string
		for _, f := range r.Of(kind) {
			got = append(got, f.Rule+f.Object)
		}
		if !slices.Equal(got, ids) {
			t.Errorf("%s: got %v, want %v", kind, got, ids)
		}
	}
	if by := r.Of(audit.KindShadowed)[0].By; !slices.Equal(by, []string{"1"}) {
		t.Errorf("shadowed by %v", by)
	}
}

func TestA1_InterfaceAndRouteObjectsAreUsed(t *testing.T) {
	t.Parallel()
	cfg := &firemon.Config{
		Vendor: firemon.VendorPaloAlto,
		Addresses: []firemon.Address{
			{Name: "uplink", Entries: []firemon.AddressEntry{firemon.PrefixEntry(netip.MustParsePrefix("203.0.113.2/32"))}},
			{Name: "gw", Entries: []firemon.AddressEntry{firemon.HostEntry(netip.MustParseAddr("203.0.113.1"))}},
		},
		Interfaces: []firemon.Interface{{Name: "e1", AddressObjects: []string{"uplink"}}},
		Routes:     []firemon.Route{{VirtualRouter: "default", Destination: netip.MustParsePrefix("0.0.0.0/0"), Interface: "e1", Objects: []string{"gw"}}},
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if n := audit.Run(fw, audit.Options{Now: func() time.Time { return now }}).Count(audit.KindUnusedAddress); n != 0 {
		t.Fatalf("objects used by interfaces and routes reported unused: %d", n)
	}
}

func TestH4_PolicyRouteObjectsAreUsed(t *testing.T) {
	t.Parallel()
	cfg := &firemon.Config{
		Vendor:       firemon.VendorHillstone,
		Addresses:    []firemon.Address{{Name: "video", Entries: []firemon.AddressEntry{firemon.PrefixEntry(netip.MustParsePrefix("192.0.2.0/24"))}}},
		PolicyRoutes: []firemon.PolicyRoute{{Policy: "p", ID: "1", Destination: []firemon.AddressRef{firemon.NamedAddress("video")}}},
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if n := audit.Run(fw, audit.Options{Now: func() time.Time { return now }}).Count(audit.KindUnusedAddress); n != 0 {
		t.Fatalf("an object only policy routing uses is reported unused")
	}
}

func TestV1_IncompleteRuleIsReported(t *testing.T) {
	t.Parallel()
	cfg := &firemon.Config{Vendor: firemon.VendorHillstone, Rules: []firemon.SecurityRuleSpec{{ID: "6", Action: firemon.ActionPermit, Incomplete: "no source"}}}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rep := audit.Run(fw, audit.Options{Now: func() time.Time { return now }})
	if rep.Count(audit.KindIncomplete) != 1 || rep.Count(audit.KindPermitAny) != 0 {
		t.Fatalf("findings %+v", rep.Findings)
	}
}

// Rules restricted to applications take part in coverage: a later rule is
// covered when an earlier one covers its five-tuple and admits every
// application it names; a rule for any application is never covered by
// one restricted to applications.
func TestRun_ApplicationCoverage(t *testing.T) {
	t.Parallel()
	p, d := firemon.ActionPermit, firemon.ActionDeny
	withApps := func(r firemon.SecurityRuleSpec, apps ...string) firemon.SecurityRuleSpec {
		r.Conditions = []firemon.Condition{firemon.ApplicationCondition(apps...)}
		return r
	}
	cfg := &firemon.Config{
		Vendor: firemon.VendorHillstone,
		Rules: []firemon.SecurityRuleSpec{
			withApps(rule("1", d, nil, nil, "10.0.0.0/8", ""), "SSH", "RDP"),
			withApps(rule("2", d, nil, nil, "10.1.0.0/16", ""), "ssh"),  // covered by 1: same action
			withApps(rule("3", p, nil, nil, "10.2.0.0/16", ""), "SSH"),  // covered by 1: opposite action
			withApps(rule("4", p, nil, nil, "10.3.0.0/16", ""), "HTTP"), // other application: reachable
			rule("5", p, nil, nil, "10.4.0.0/16", ""),                   // any application: reachable
			rule("6", p, nil, nil, "", ""),
			withApps(rule("7", p, nil, nil, "10.5.0.0/16", ""), "DNS"), // covered by 6, which matches any application
		},
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]audit.Kind{}
	for _, f := range audit.Run(fw, audit.Options{Now: func() time.Time { return now }}).Findings {
		if f.Kind == audit.KindRedundant || f.Kind == audit.KindShadowed {
			kinds[f.Rule] = f.Kind
		}
	}
	want := map[string]audit.Kind{"2": audit.KindRedundant, "3": audit.KindShadowed, "7": audit.KindRedundant}
	if len(kinds) != len(want) {
		t.Fatalf("got %v, want %v", kinds, want)
	}
	for id, k := range want {
		if kinds[id] != k {
			t.Fatalf("rule %s: got %v, want %v (all %v)", id, kinds[id], k, kinds)
		}
	}
}
