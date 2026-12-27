package oracle_test

import (
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// natRoundTrip looks every one-host static mapping and destination NAT up
// from both ends: the internal address must show the public one it is
// published at, and the public address the internal one it maps to.
func natRoundTrip(fw *firemon.Firewall, c corpusCounts) []string {
	e := query.New(fw, query.Options{Now: func() time.Time { return at }})
	var failures []string
	before := c["nat_entries"]
	applicable := false
	for _, m := range fw.StaticMappings() {
		c["nat_candidates"]++
		if m.Spec().Disabled {
			c["nat_skipped_disabled"]++
			continue
		}
		applicable = true
		if !m.Decidable() {
			c["nat_skipped_undecidable"]++
			continue
		}
		inside, mapped := m.Real(), m.Mapped()
		if _, ok := inside.Single(); !ok {
			c["nat_skipped_nonhost"]++
			continue
		}
		c["nat_entries"]++
		id := m.Spec().ID
		if !slices.ContainsFunc(e.NATLookup(inside, noService), func(u query.NATUse) bool {
			return u.Static == m && u.RuleID == id && u.Role == query.NATRolePublished && u.Match.Dst.Equal(mapped)
		}) {
			failures = append(failures, fmt.Sprintf("static %s: %s is not shown published at %s", id, inside, mapped))
		}
		if !slices.ContainsFunc(e.NATLookup(mapped, noService), func(u query.NATUse) bool {
			return u.Static == m && u.RuleID == id && u.Role == query.NATRoleInbound && u.Translated.Equal(inside)
		}) {
			failures = append(failures, fmt.Sprintf("static %s: %s is not shown mapped to %s", id, mapped, inside))
		}
	}
	for _, r := range fw.NATRules() {
		c["nat_candidates"]++
		switch {
		case r.Spec().Disabled:
			c["nat_skipped_disabled"]++
			continue
		case r.Exempts():
			c["nat_skipped_exempt"]++
			continue
		case !r.Translates(firemon.NATKindDestination):
			c["nat_skipped_source_only"]++
			continue
		}
		applicable = true
		if !r.Decidable() {
			c["nat_skipped_undecidable"]++
			continue
		}
		inner := r.Translated(firemon.NATKindDestination)
		if _, ok := inner.Single(); !ok {
			c["nat_skipped_nonhost"]++
			continue
		}
		c["nat_entries"]++
		public, id := r.Match().Dst, r.Spec().ID
		service := r.Match().Service
		if port := r.Spec().TranslatedDestination.Port; port != 0 {
			c["nat_port_translations"]++
			service = service.WithDestinationPort(port)
		}
		if !slices.ContainsFunc(e.NATLookup(inner, noService), func(u query.NATUse) bool {
			return u.Rule == r && u.RuleID == id && u.Role == query.NATRolePublished && u.Match.Dst.Equal(public) && u.Service.Equal(service)
		}) {
			failures = append(failures, fmt.Sprintf("dnat %s: publication of %s at %s does not match", id, inner, public))
		}
		if !slices.ContainsFunc(e.NATLookup(public, noService), func(u query.NATUse) bool {
			return u.Rule == r && u.RuleID == id && u.Role == query.NATRoleInbound && u.Translated.Equal(inner) && u.Service.Equal(service)
		}) {
			failures = append(failures, fmt.Sprintf("dnat %s: translation of %s to %s does not match", id, public, inner))
		}
	}
	switch {
	case !applicable:
		c["nat_not_applicable"]++
	case c["nat_entries"] == before:
		c["nat_uncovered"]++
	}
	c["nat_mismatches"] += len(failures)
	return failures
}

func TestNATRoundTrip_Fixtures(t *testing.T) {
	t.Parallel()
	counts := corpusCounts{}
	for _, path := range []string{
		filepath.Join("..", "..", "vendors", "hillstone", "testdata", "basic.conf"),
		filepath.Join("..", "..", "vendors", "paloalto", "testdata", "basic.conf"),
	} {
		d, ok := loadDevice(t, path)
		if !ok {
			t.Fatal("fixture not recognised")
		}
		if !sourceNATIndexes(d.fw, counts) {
			t.Errorf("source NAT indexes: %v", counts)
		}
		failures := natRoundTrip(d.fw, counts)
		for _, f := range failures {
			t.Error(f)
		}
	}
	if counts["nat_entries"] == 0 || counts["snat_entries"] == 0 || counts["snat_skipped_interface"] == 0 {
		t.Fatalf("incomplete fixture coverage: %v", counts)
	}
}

// TestNATRoundTrip_Corpus runs the round trip on the private corpus; it
// prints aggregate counts only (TST-3).
func TestNATRoundTrip_Corpus(t *testing.T) {
	t.Parallel()
	checkCorpus(t, func(d device, c corpusCounts) bool {
		failures := natRoundTrip(d.fw, c)
		return sourceNATIndexes(d.fw, c) && len(failures) == 0
	})
}

// noService looks up every service.
var noService traffic.ServiceSet
