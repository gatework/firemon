package oracle_test

import (
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

const sourceLookupLimit = 16

// Check the two configured source-NAT indexes. A hit here says nothing
// about reachability, precedence or which session address was allocated.
// Each lookup can scan the whole policy, so cap work separately per view.
func sourceNATIndexes(fw *firemon.Firewall, c corpusCounts) bool {
	e := query.New(fw, query.Options{Now: func() time.Time { return at }})
	checked, eligible, failed := 0, 0, 0
	for _, r := range fw.NATRulesFor(firemon.NATKindSource) {
		c["snat_candidates"]++
		spec := r.Spec()
		switch {
		case spec.Disabled:
			c["snat_skipped_disabled"]++
			continue
		case spec.TranslatedSource.Mode == firemon.TranslationModeNone:
			c["snat_skipped_no_translation"]++
			continue
		}
		eligible++
		src, pool := r.Match().Src, r.Translated(firemon.NATKindSource)
		switch {
		case !r.Decidable():
			c["snat_skipped_undecidable"]++
			continue
		case spec.TranslatedSource.Mode != firemon.TranslationModeAddress:
			c["snat_skipped_interface"]++
			continue
		case r.Match().IsEmpty() || pool.IsEmpty():
			c["snat_skipped_empty"]++
			continue
		case src.Equal(traffic.AnyAddress()) || src.Equal(traffic.AnyIPv4()) || src.Equal(traffic.AnyIPv6()):
			// A pool member is intentionally hidden as a wildcard source.
			c["snat_skipped_wildcard"]++
			continue
		case checked >= sourceLookupLimit:
			c["snat_skipped_limit"]++
			continue
		}
		checked++
		indexed := func(addr traffic.AddressSet, role query.NATRole) bool {
			return slices.ContainsFunc(e.NATLookup(addr, noService), func(u query.NATUse) bool {
				return u.Rule == r && u.RuleID == spec.ID && u.RuleNumber == r.RuleNumber() &&
					u.Side == firemon.NATKindSource && u.Role == role && u.Match.Equal(r.Match()) &&
					u.Translated.Equal(pool) && u.FixedAddress == spec.TranslatedSource.StaticIP &&
					u.PortTranslation == spec.TranslatedSource.PortTranslation
			})
		}
		if !indexed(src, query.NATRoleOutbound) {
			c["snat_outbound_mismatch"]++
			failed++
		}
		if !indexed(pool, query.NATRolePool) {
			c["snat_pool_mismatch"]++
			failed++
		}
	}
	c["snat_entries"] += checked
	c["snat_mismatches"] += failed
	switch {
	case eligible == 0:
		c["snat_not_applicable"]++
	case checked == 0:
		c["snat_uncovered"]++
	}
	return failed == 0
}

// Use the fixture's native interfaces, objects and routes, then give the
// parser overlapping source translations and an exemption. The expected
// tuples below are literal, independent of the compiled NAT entries.
func TestSourceNATPathsAndReverseIndexes(t *testing.T) {
	t.Parallel()
	d, ok := loadDevice(t, filepath.Join("..", "..", "vendors", "paloalto", "testdata", "basic.conf"))
	prefix, _, cut := strings.Cut(d.text, "set rulebase security rules ")
	if !ok || !cut {
		t.Fatal("PAN-OS network fixture missing")
	}
	const rules = `set rulebase security rules allow action allow
set rulebase nat rules preserve from trust
set rulebase nat rules preserve to untrust
set rulebase nat rules preserve source 10.0.0.33
set rulebase nat rules preserve destination 198.51.100.200
set rulebase nat rules pair from trust
set rulebase nat rules pair to untrust
set rulebase nat rules pair source 10.0.0.16/29
set rulebase nat rules pair source-translation static-ip translated-address 198.51.100.96/29
set rulebase nat rules pair source-translation static-ip bi-directional yes
set rulebase nat rules pool from trust
set rulebase nat rules pool to untrust
set rulebase nat rules pool source 10.0.0.32/29
set rulebase nat rules pool source-translation dynamic-ip-and-port translated-address [ 198.51.100.120 198.51.100.123 ]
`
	views, recognized, err := parseDevices(t.Context(), []byte(prefix+rules))
	if err != nil || !recognized || len(views) != 1 {
		t.Fatalf("parse PAN-OS test policy: %v", err)
	}
	fw := views[0].fw
	counts := corpusCounts{}
	if !sourceNATIndexes(fw, counts) || counts["snat_entries"] != 2 || counts["snat_skipped_no_translation"] != 1 {
		t.Fatalf("source indexes: %v", counts)
	}
	e := query.New(fw, query.Options{})
	hostIP := func(s string) traffic.AddressSet { return host(netip.MustParseAddr(s)) }
	peer := hostIP("198.51.100.200")
	privateHost, mapped := hostIP("10.0.0.18"), hostIP("198.51.100.98")
	exempt, client := hostIP("10.0.0.33"), hostIP("10.0.0.34")
	pool := hostIP("198.51.100.120").Union(hostIP("198.51.100.123"))
	for _, u := range e.NATLookup(hostIP("198.51.100.121"), noService) {
		if u.RuleID == "pool" && u.Role == query.NATRolePool {
			t.Fatal("the gap between pool members was treated as a translated address")
		}
	}
	svc := traffic.NewService(traffic.ProtocolTCP, traffic.Port(4096), traffic.Port(443))
	pat := traffic.PortService(traffic.ProtocolTCP, traffic.Port(443))
	for _, tc := range []struct {
		name, id, exit               string
		position                     int
		src, dst, afterSrc, afterDst traffic.AddressSet
		service                      traffic.ServiceSet
		role                         query.NATRole
		addr                         traffic.AddressSet
	}{
		{"exempt", "preserve", "ethernet1/1", 1, exempt, peer, exempt, peer, svc, query.NATRoleExempt, exempt},
		{"source", "pair", "ethernet1/1", 2, privateHost, peer, mapped, peer, svc, query.NATRoleOutbound, privateHost},
		{"reverse source", "pair", "ethernet1/1", 2, privateHost, peer, mapped, peer, svc, query.NATRolePool, mapped},
		{"inbound", "pair", "ethernet1/2", 2, peer, mapped, peer, privateHost, svc, query.NATRoleInbound, mapped},
		{"publication", "pair", "ethernet1/2", 2, peer, mapped, peer, privateHost, svc, query.NATRolePublished, privateHost},
		{"dynamic PAT", "pool", "ethernet1/1", 3, client, peer, pool, peer, pat, query.NATRoleOutbound, client},
		{"pool member", "pool", "ethernet1/1", 3, client, peer, pool, peer, pat, query.NATRolePool, hostIP("198.51.100.123")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req := query.Request{Src: tc.src, Dst: tc.dst, Service: svc, Strict: true, At: at}
			want := traffic.Space{Src: tc.afterSrc, Dst: tc.afterDst, Service: tc.service}
			res, err := e.QueryContext(t.Context(), req)
			if err != nil || res.Verdict != query.VerdictAllowed || len(res.Paths) != 1 {
				t.Fatalf("one allowed path required: %v, %v", res, err)
			}
			path := res.Paths[0]
			if path.Egress != tc.exit || !path.Policy.Equal(req.Space()) || !path.Leaving().Equal(want) {
				t.Fatalf("exit %q, policy %s, wire %s; want %q, %s, %s", path.Egress, path.Policy, path.Leaving(), tc.exit, req.Space(), want)
			}
			if tc.role == query.NATRoleExempt && (len(path.Exemptions) != 1 || len(path.SourceNAT) != 0 || path.DestinationNAT != nil) {
				t.Fatal("no-NAT rule did not consume the matching packet")
			}
			uses, err := e.NATLookupInContext(t.Context(), tc.addr, svc, query.NATLookupOptions{Source: tc.src, Destination: tc.dst})
			if err != nil {
				t.Fatal(err)
			}
			var found int
			var shadowed bool
			address := tc.afterSrc
			switch tc.role {
			case query.NATRoleExempt:
				address = traffic.AddressSet{}
			case query.NATRoleInbound, query.NATRolePublished:
				address = tc.afterDst
			case query.NATRoleOutbound, query.NATRolePool, query.NATRoleUnset:
			}
			for _, u := range uses {
				if tc.role == query.NATRoleExempt && u.RuleID == "pool" {
					shadowed = u.State == query.NATStateShadowed && !u.ConfirmedMatch && u.ShadowedBy == "preserve"
				}
				if u.Role != tc.role {
					continue
				}
				for _, m := range u.FirstMatches {
					found++
					if u.RuleID != tc.id || u.RuleNumber != tc.position || !u.ConfirmedMatch || u.State != query.NATStateActive ||
						u.Bidirectional != (tc.id == "pair") || m.SourcePortDynamic != (tc.id == "pool") ||
						m.EgressInterface != tc.exit || !m.Address.Equal(address) || !m.Before.Equal(req.Space()) || !m.After.Equal(want) || !m.ServiceAfter.Equal(tc.service) {
						t.Fatalf("unexpected %s/%d (%s): %+v", u.RuleID, u.RuleNumber, u.State, m)
					}
				}
			}
			if tc.role == query.NATRoleExempt && !shadowed {
				t.Fatal("later pool was not marked shadowed by the exemption")
			}
			if found != 1 {
				t.Fatalf("got %d confirmed %s matches, want one: %+v", found, tc.role, uses)
			}
		})
	}
}

func TestSourceNATIndexCoverage(t *testing.T) {
	t.Parallel()
	counts := corpusCounts{}
	cfg := &firemon.Config{Vendor: firemon.VendorHillstone}
	check := func() {
		t.Helper()
		if !sourceNATIndexes(compileSample(t, cfg), counts) {
			t.Fatalf("unexpected source index failures: %v", counts)
		}
	}
	check()
	translation := firemon.Translation{Mode: firemon.TranslationModeAddress,
		Addresses: []firemon.AddressRef{firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr("198.51.100.20")))}}
	cfg.NATRules = []firemon.NATRuleSpec{
		{ID: "disabled", Disabled: true, TranslatedSource: translation},
		{ID: "wildcard", TranslatedSource: translation},
		{ID: "dynamic", TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeInterface}},
		{ID: "unknown", Source: []firemon.AddressRef{firemon.NamedAddress("missing")}, TranslatedSource: translation},
	}
	check()
	cfg.NATRules = nil
	for i := range sourceLookupLimit + 1 {
		src := netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)})
		cfg.NATRules = append(cfg.NATRules, firemon.NATRuleSpec{ID: strconv.Itoa(i + 1),
			Source: []firemon.AddressRef{firemon.InlineAddress(firemon.HostEntry(src))}, TranslatedSource: translation})
	}
	check()
	for _, key := range []string{"snat_not_applicable", "snat_uncovered", "snat_skipped_disabled", "snat_skipped_wildcard", "snat_skipped_interface", "snat_skipped_undecidable", "snat_skipped_limit"} {
		if counts[key] != 1 {
			t.Fatalf("expected one %s: %v", key, counts)
		}
	}
	if counts["snat_entries"] != sourceLookupLimit || counts["snat_candidates"] != sourceLookupLimit+5 {
		t.Fatalf("unbalanced sample counts: %v", counts)
	}
}
