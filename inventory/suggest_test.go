package inventory_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/inventory"
)

// bridged is a transparent firewall: l2-trust and l2-untrust bridge two
// ports, the only routed interface is the management port.
func bridged(t *testing.T, rules ...firemon.SecurityRuleSpec) *firemon.Firewall {
	t.Helper()
	cfg := &firemon.Config{
		Vendor:         firemon.VendorHillstone,
		Semantics:      firemon.Semantics{InterzoneAction: firemon.ActionDeny, IntrazoneAction: firemon.ActionPermit, DefaultVirtualRouter: "vr"},
		VirtualRouters: []firemon.VirtualRouter{{Name: "vr"}},
		Zones:          []firemon.Zone{{Name: "l2-trust", Mode: firemon.ZoneModeLayer2}, {Name: "l2-untrust", Mode: firemon.ZoneModeLayer2}, {Name: "mgt"}},
		Interfaces: []firemon.Interface{
			{Name: "e1", Zone: "l2-trust"}, {Name: "e2", Zone: "l2-untrust"},
			{Name: "MGT0", Zone: "mgt", VirtualRouter: "vr", Management: true, Addresses: []netip.Prefix{netip.MustParsePrefix("10.9.0.5/16")}},
		},
		Routes: []firemon.Route{{VirtualRouter: "vr", Destination: netip.MustParsePrefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("10.9.0.1")}},
		Rules:  rules,
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return fw
}

func zoneRule(id, from, to, src, dst string) firemon.SecurityRuleSpec {
	r := firemon.SecurityRuleSpec{ID: id, Action: firemon.ActionPermit, From: []string{from}, To: []string{to}}
	if src != "" {
		r.Source = []firemon.AddressRef{firemon.InlineAddress(firemon.PrefixEntry(netip.MustParsePrefix(src)))}
	}
	if dst != "" {
		r.Destination = []firemon.AddressRef{firemon.InlineAddress(firemon.PrefixEntry(netip.MustParsePrefix(dst)))}
	}
	return r
}

// The networks rules name with a layer-2 zone are proposed for it; the
// untrust zone faces everything; the management port claims nothing.
func TestSuggestZones(t *testing.T) {
	t.Parallel()
	fw := bridged(t,
		zoneRule("1", "l2-trust", "l2-untrust", "10.20.1.0/24", ""),
		zoneRule("2", "l2-untrust", "l2-trust", "", "10.20.8.9/32"),
		zoneRule("3", "l2-untrust", "l2-trust", "", "10.21.0.5/32"), // once: no evidence
	)
	inv, err := inventory.New([]inventory.Member{{Name: "tp", Firewall: fw}}, inventory.Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	got := inv.SuggestZones()
	if len(got) != 1 || got[0].Confidence != "high" || len(got[0].Zones) != 2 {
		t.Fatalf("%+v", got)
	}
	for _, z := range got[0].Zones {
		switch z.Zone {
		case "l2-trust":
			if !z.Protected || len(z.Networks) != 1 || z.Networks[0].String() != "10.20.0.0/16" || z.Evidence[0] != 2 {
				t.Fatalf("trust %+v", z)
			}
		case "l2-untrust":
			if z.Protected || z.Networks[0].String() != "0.0.0.0/0" {
				t.Fatalf("untrust %+v", z)
			}
		}
	}
	// The management port routes nothing the firewall inspects: it owns
	// no address, so a request it cannot place still needs zones.
	tr, err := inv.Locate(request("10.9.3.3", "10.20.1.1", "tcp/22"))
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.Crossings) != 0 {
		t.Fatalf("crossings %v", names(tr))
	}
}

func TestSuggestZonesWithMissingMembers(t *testing.T) {
	t.Parallel()
	inv, err := inventory.New([]inventory.Member{{
		Name: "backup", Cluster: "site", DeclaredRole: inventory.RoleBackup, Firewall: bridged(t),
	}}, inventory.Options{ExpectedMembers: []inventory.Membership{
		{Name: "active", Cluster: "site", DeclaredRole: inventory.RoleActive},
		{Name: "missing"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	got := inv.SuggestZones()
	if len(got) != 1 || got[0].Cluster != "site" || got[0].EvaluatedMember != "backup" ||
		!slices.Equal(got[0].Members, []string{"active", "backup"}) {
		t.Fatalf("suggestions %+v", got)
	}
}

func TestSuggestZones_DistinctRules(t *testing.T) {
	t.Parallel()
	repeated := zoneRule("one", "l2-trust", "l2-trust", "192.0.2.1/32", "192.0.2.9/32")
	repeated.Source = append(repeated.Source, firemon.InlineAddress(firemon.PrefixEntry(netip.MustParsePrefix("192.0.2.5/32"))))
	another := zoneRule("two", "l2-untrust", "l2-trust", "", "192.0.2.8/32")
	for _, tc := range []struct {
		name       string
		rules      []firemon.SecurityRuleSpec
		confidence string
	}{
		{"one rule on both sides of the zone", []firemon.SecurityRuleSpec{repeated}, "none"},
		{"two distinct rules", []firemon.SecurityRuleSpec{repeated, another}, "high"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			inv, err := inventory.New([]inventory.Member{{Name: "lab", Firewall: bridged(t, tc.rules...)}}, inventory.Options{})
			if err != nil {
				t.Fatal(err)
			}
			s := inv.SuggestZones()[0]
			z := s.Zones[0]
			if s.Confidence != tc.confidence || !z.Protected {
				t.Fatalf("confidence %q, zone %+v", s.Confidence, z)
			}
			if len(tc.rules) == 1 {
				if len(z.Networks) != 0 || len(z.Evidence) != 0 {
					t.Errorf("one rule proposed %+v", z)
				}
			} else if len(z.Networks) != 1 || z.Networks[0].String() != "192.0.0.0/16" || len(z.Evidence) != 1 || z.Evidence[0] != 2 {
				t.Errorf("two rules proposed %+v", z)
			}
		})
	}
}

func TestSuggestZones_OverlappingEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, inside, outside, confidence string
	}{
		{"outside encloses inside", "192.0.0.0/16", "192.0.0.0/12", "low"},
		{"inside encloses outside", "192.0.0.0/12", "192.0.0.0/16", "low"},
		{"disjoint observations", "192.0.0.0/12", "198.51.100.0/24", "high"},
		{"any outside", "192.0.0.0/12", "", "high"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fw := bridged(t,
				zoneRule("one", "l2-trust", "l2-untrust", tc.inside, tc.outside),
				zoneRule("two", "l2-trust", "l2-untrust", tc.inside, ""),
			)
			inv, err := inventory.New([]inventory.Member{{Name: "lab", Firewall: fw}}, inventory.Options{})
			if err != nil {
				t.Fatal(err)
			}
			if got := inv.SuggestZones()[0].Confidence; got != tc.confidence {
				t.Errorf("confidence %q, want %q", got, tc.confidence)
			}
		})
	}
}

// A firewall that routes the request at layer 3 but also bridges, without
// zone bindings, is taken not to bridge it: a premise; strict asks for the
// zones as before.
func TestLocate_BridgeAssumed(t *testing.T) {
	t.Parallel()
	cfg := &firemon.Config{
		Vendor:         firemon.VendorPaloAlto,
		Semantics:      firemon.Semantics{InterzoneAction: firemon.ActionDeny, IntrazoneAction: firemon.ActionPermit, DefaultVirtualRouter: "vr"},
		VirtualRouters: []firemon.VirtualRouter{{Name: "vr"}},
		Zones:          []firemon.Zone{{Name: "inside"}, {Name: "outside"}, {Name: "vw-a", Mode: firemon.ZoneModeLayer2}, {Name: "vw-b", Mode: firemon.ZoneModeLayer2}},
		Interfaces: []firemon.Interface{
			{Name: "e1", Zone: "inside", VirtualRouter: "vr", Addresses: []netip.Prefix{netip.MustParsePrefix("10.30.0.1/16")}},
			{Name: "e2", Zone: "outside", VirtualRouter: "vr", Addresses: []netip.Prefix{netip.MustParsePrefix("203.0.113.2/30")}},
			{Name: "e3", Zone: "vw-a"}, {Name: "e4", Zone: "vw-b"},
		},
		Routes: []firemon.Route{{VirtualRouter: "vr", Destination: netip.MustParsePrefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("203.0.113.1")}},
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: fw}}, inventory.Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	req := request("10.30.1.1", "10.30.2.2", "tcp/22") // both behind e1: routed, not crossing
	tr, err := inv.Locate(req)
	if err != nil {
		t.Fatal(err)
	}
	if len(tr.ZonesNeeded) != 0 || len(tr.BridgeAssumed) != 1 || tr.BridgeAssumed[0] != "edge" {
		t.Fatalf("zones needed %v, bridge assumed %v", tr.ZonesNeeded, tr.BridgeAssumed)
	}
	strict := req
	strict.Strict = true
	if tr, _ = inv.Locate(strict); len(tr.ZonesNeeded) != 1 || len(tr.BridgeAssumed) != 0 {
		t.Fatalf("strict: zones needed %v, bridge assumed %v", tr.ZonesNeeded, tr.BridgeAssumed)
	}
}
