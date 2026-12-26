package converge_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/converge"
	"github.com/gatework/firemon/design"
)

func TestMergeRechecksSourceRules(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rule := func(id, addr string) firemon.SecurityRuleSpec {
		return firemon.SecurityRuleSpec{ID: id, Action: firemon.ActionPermit, From: []string{"lan"}, To: []string{"wan"},
			Source: []firemon.AddressRef{firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr(addr)))}}
	}
	for _, tc := range []struct {
		name  string
		alter func(*firemon.SecurityRuleSpec)
	}{
		{"disabled", func(r *firemon.SecurityRuleSpec) { r.Disabled = true }},
		{"expired", func(r *firemon.SecurityRuleSpec) { r.Window.End = now.Add(-time.Hour) }},
		{"other zone", func(r *firemon.SecurityRuleSpec) { r.From = []string{"vpn"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			first, later := rule("first", "192.0.2.1"), rule("later", "192.0.2.2")
			tc.alter(&later)
			// Remove a redundant rule so the original zone sees no change.
			duplicate := later
			duplicate.ID = "duplicate"
			fw, err := firemon.Compile(&firemon.Config{Vendor: firemon.VendorPaloAlto,
				Zones: []firemon.Zone{{Name: "lan"}, {Name: "wan"}, {Name: "vpn"}},
				Rules: []firemon.SecurityRuleSpec{first, later, duplicate}})
			if err != nil {
				t.Fatal(err)
			}
			rep := converge.Report{Baseline: fw.Fingerprint(), Findings: []converge.Finding{{
				ID: "mergeable:first", Category: converge.CategoryMergeable, Tier: converge.TierSafe,
				Rules: []string{"first", "later"}, Merge: &converge.Merge{Keep: "first", Remove: []string{"later"}, Field: design.FieldSource},
			}}}
			plan, err := converge.Plan(fw, rep, converge.Selection{}, converge.PlanOptions{Now: func() time.Time { return now }})
			if err == nil && plan.Verified {
				t.Fatal("merge expanded lan -> wan beyond original coverage")
			}
		})
	}
}
