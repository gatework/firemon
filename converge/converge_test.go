package converge_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/converge"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/hits"
)

func TestReviewCancellationAndObservationCutoff(t *testing.T) {
	t.Parallel()
	fw, err := firemon.Compile(&firemon.Config{Vendor: firemon.VendorPaloAlto,
		Rules: []firemon.SecurityRuleSpec{{ID: "one", Action: firemon.ActionPermit}}})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC)
	s := hits.Snapshot{Firewall: "edge", Taken: at.Add(time.Hour), Since: at.Add(-90 * 24 * time.Hour), Counters: []hits.Counter{{Rule: "one"}}}
	opts := converge.Options{Hits: &s, Now: func() time.Time { return at }}
	report := converge.Analyze(fw, opts)
	broad, ok := report.Find("broad:one")
	if !ok || broad.Evidence != converge.EvidenceStatic || !slices.Equal(report.FutureHitMembers, []string{"edge"}) {
		t.Fatalf("future counter in historical review: %+v", report)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if r, err := converge.AnalyzeContext(ctx, fw, opts); !errors.Is(err, context.Canceled) || len(r.Findings) != 0 {
		t.Fatalf("canceled review: %+v, %v", r, err)
	}
	if p, err := converge.PlanContext(ctx, fw, report, converge.Selection{}, converge.PlanOptions{}); !errors.Is(err, context.Canceled) || p != nil {
		t.Fatalf("canceled cleanup: %v, %v", p, err)
	}
}

func TestAnalyze_HAWithoutRoster(t *testing.T) {
	t.Parallel()
	fw, err := firemon.Compile(&firemon.Config{
		Vendor: firemon.VendorPaloAlto, HAEnabled: true,
		Rules: []firemon.SecurityRuleSpec{{ID: "wide", Action: firemon.ActionPermit}},
	})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	snap := hits.Snapshot{Firewall: "member", Taken: now, Since: now.Add(-60 * 24 * time.Hour), Counters: []hits.Counter{{Rule: "wide"}}}
	for _, count := range []uint64{0, 5} {
		snap.Counters[0].Hits = count
		r := converge.Analyze(fw, converge.Options{Hits: &snap})
		f, ok := r.Find(converge.CategoryBroad.String() + ":wide")
		if !ok || !r.HitRosterIncomplete || r.Count(converge.CategoryZeroHit) != 0 || slices.Contains(f.Reasons, converge.ReasonNoHits) ||
			slices.Contains(f.Reasons, converge.ReasonHits) != (count > 0) {
			t.Fatalf("single HA member, %d hits: %+v", count, r)
		}
	}
}

func TestDuplicateObjects(t *testing.T) {
	t.Parallel()
	host := func(name, a string) firemon.Address {
		return firemon.Address{Name: name, Entries: []firemon.AddressEntry{firemon.HostEntry(netip.MustParseAddr(a))}}
	}
	cfg := &firemon.Config{
		Vendor:    firemon.VendorHillstone,
		Addresses: []firemon.Address{host("web", "192.0.2.10"), host("Host_192.0.2.10", "192.0.2.10"), host("db", "192.0.2.20")},
		Rules: []firemon.SecurityRuleSpec{
			{ID: "1", Action: firemon.ActionPermit, Destination: []firemon.AddressRef{firemon.NamedAddress("web")}},
			{ID: "2", Action: firemon.ActionPermit, Destination: []firemon.AddressRef{firemon.NamedAddress("Host_192.0.2.10"), firemon.NamedAddress("db")}},
		},
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rep := converge.Analyze(fw, converge.Options{Now: func() time.Time { return time.Unix(0, 0) }})
	if rep.Count(converge.CategoryDuplicateObject) != 1 {
		t.Fatalf("web and Host_192.0.2.10 hold the same host: %+v", rep.Findings)
	}
	i := slices.IndexFunc(rep.Findings, func(f converge.Finding) bool { return f.Category == converge.CategoryDuplicateObject })
	f := rep.Findings[i]
	if f.Tier != converge.TierReview || len(f.Objects) != 2 {
		t.Fatalf("finding %+v", f)
	}
}

func TestMergePreservesInterveningRuleTreatment(t *testing.T) {
	t.Parallel()
	rule := func(id string, sources ...string) firemon.SecurityRuleSpec {
		r := firemon.SecurityRuleSpec{ID: id, Action: firemon.ActionPermit}
		for _, s := range sources {
			r.Source = append(r.Source, firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr(s))))
		}
		return r
	}
	// Moving "later" before "inspected" would let .2 bypass its profile
	// and log forwarding while the permit verdict stays the same.
	rules := []firemon.SecurityRuleSpec{
		rule("first", "192.0.2.1"),
		rule("inspected", "192.0.2.2"),
		rule("later", "192.0.2.2", "192.0.2.3"),
	}
	rules[1].Log = firemon.Logging{End: true, Forward: "audit"}
	rules[1].Inspection = []string{"ips strict"}
	fw, err := firemon.Compile(&firemon.Config{Vendor: firemon.VendorPaloAlto, Rules: rules})
	if err != nil {
		t.Fatal(err)
	}
	rep := converge.Analyze(fw, converge.Options{})
	if f, ok := rep.Find("mergeable:first"); ok {
		t.Fatalf("merge changes the treatment of 192.0.2.2: %+v", f)
	}
	// A caller-supplied selection must also pass the independent plan proof.
	rep.Findings = []converge.Finding{{ID: "mergeable:first", Category: converge.CategoryMergeable, Tier: converge.TierSafe,
		Rules: []string{"first", "later"}, Merge: &converge.Merge{Keep: "first", Remove: []string{"later"}, Field: design.FieldSource}}}
	plan, err := converge.Plan(fw, rep, converge.Selection{}, converge.PlanOptions{})
	if err != nil || plan.Verified {
		t.Fatalf("effective log/inspection changed in a verified cleanup: %v, %v", plan, err)
	}
}

func TestAnalyzeCountsHaveUniqueRulesAndMatchingVendor(t *testing.T) {
	t.Parallel()
	rule := func(id, addr string) firemon.SecurityRuleSpec {
		return firemon.SecurityRuleSpec{ID: id, Action: firemon.ActionPermit,
			Source: []firemon.AddressRef{firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr(addr)))}}
	}
	fw, err := firemon.Compile(&firemon.Config{Vendor: firemon.VendorPaloAlto, Rules: []firemon.SecurityRuleSpec{
		rule("repeated", "192.0.2.1"), rule("repeated", "192.0.2.2"), rule("unique", "192.0.2.3"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	snap := hits.Snapshot{Taken: time.Unix(4_000_000, 0), Since: time.Unix(0, 0), Counters: []hits.Counter{{Rule: "repeated"}, {Rule: "unique"}}}
	for _, vendor := range []firemon.Vendor{firemon.VendorPaloAlto, firemon.VendorHillstone} {
		snap.Vendor = vendor
		rep := converge.Analyze(fw, converge.Options{Hits: &snap})
		for _, f := range rep.Findings {
			if f.Evidence == converge.EvidenceStatic {
				continue
			}
			if vendor != fw.Vendor() || slices.Contains(f.Rules, "repeated") {
				t.Fatalf("ambiguous hit evidence: %s %+v", vendor, f)
			}
		}
		if f, ok := rep.Find("broad:unique"); !ok || (f.Evidence == converge.EvidenceBoth) != (vendor == fw.Vendor()) {
			t.Fatalf("unique rule's counter from %s: %+v", vendor, f)
		}
	}
}

// A rule with criteria the model does not hold cannot be restored by a
// rollback, so deleting it is for review even when it is disabled.
func TestAnalyze_UnrestorableRuleIsReview(t *testing.T) {
	t.Parallel()
	cfg := &firemon.Config{
		Vendor: firemon.VendorHillstone,
		Rules: []firemon.SecurityRuleSpec{
			{ID: "1", Action: firemon.ActionPermit, Disabled: true, Conditions: []firemon.Condition{firemon.Criterion(firemon.ConditionUser, "user alice", "alice")}},
			{ID: "2", Action: firemon.ActionPermit, Disabled: true},
		},
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rep := converge.Analyze(fw, converge.Options{Now: func() time.Time { return time.Unix(0, 0) }})
	for id, want := range map[string]converge.Tier{"1": converge.TierReview, "2": converge.TierSafe} {
		f, ok := rep.Find("disabled:" + id)
		if !ok || f.Tier != want {
			t.Errorf("rule %s: %+v, want tier %s", id, f, want)
		}
	}
}

func TestCoverageRetainsEarlierOppositeAction(t *testing.T) {
	t.Parallel()
	deny := firemon.SecurityRuleSpec{ID: "1", Action: firemon.ActionDeny}
	permit := firemon.SecurityRuleSpec{ID: "2", Action: firemon.ActionPermit}
	target := firemon.SecurityRuleSpec{ID: "3", Action: firemon.ActionPermit, Source: []firemon.AddressRef{firemon.InlineAddress(firemon.PrefixEntry(netip.MustParsePrefix("192.0.2.0/24")))}}
	for _, tc := range []struct {
		name   string
		setup  func(a, b, c *firemon.SecurityRuleSpec)
		budget int
		by     []string
	}{
		{"narrow zone", func(a, _, _ *firemon.SecurityRuleSpec) { a.From = []string{"trust"} }, 0, []string{"1", "2"}},
		{"narrow application", func(a, _, _ *firemon.SecurityRuleSpec) {
			a.Conditions = []firemon.Condition{firemon.ApplicationCondition("ssh")}
		}, 0, []string{"1", "2"}},
		{"disjoint intra-zone scope", func(a, _, c *firemon.SecurityRuleSpec) {
			a.Scope = firemon.ZoneScopeIntra
			c.From, c.To = []string{"trust"}, []string{"outside"}
		}, 0, []string{"2"}},
		{"disjoint inter-zone scope", func(a, _, c *firemon.SecurityRuleSpec) {
			a.Scope = firemon.ZoneScopeInter
			c.From, c.To = []string{"trust"}, []string{"trust"}
		}, 0, []string{"2"}},
		{"disjoint applications", func(a, _, c *firemon.SecurityRuleSpec) {
			a.Conditions = []firemon.Condition{firemon.ApplicationCondition("ssh")}
			c.Conditions = []firemon.Condition{firemon.ApplicationCondition("smtp")}
		}, 0, []string{"2"}},
		{"fully hidden deny", func(a, b, _ *firemon.SecurityRuleSpec) { a.From = []string{"trust"}; *a, *b = *b, *a }, 0, []string{"2"}},
		{"fragment budget", func(a, _, _ *firemon.SecurityRuleSpec) {
			a.Source = []firemon.AddressRef{firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr("192.0.2.1")))}
			a.Destination = []firemon.AddressRef{firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr("203.0.113.1")))}
		}, 1, []string{"1", "2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			a, b, c := deny, permit, target
			tc.setup(&a, &b, &c)
			cfg := &firemon.Config{Vendor: firemon.VendorHillstone, Zones: []firemon.Zone{{Name: "trust"}, {Name: "outside"}}, Rules: []firemon.SecurityRuleSpec{a, b, c}}
			fw, err := firemon.Compile(cfg)
			if err != nil {
				t.Fatal(err)
			}
			report := converge.Analyze(fw, converge.Options{MaxSpaces: tc.budget})
			category, tier := converge.CategoryRedundant, converge.TierSafe
			if len(tc.by) > 1 {
				category, tier = converge.CategoryShadowed, converge.TierReview
			}
			f, ok := report.Find(category.String() + ":3")
			if !ok || f.Tier != tier || !slices.Equal(f.By, tc.by) {
				t.Fatalf("finding %+v, wanted %s %s via %v", f, category, tier, tc.by)
			}
			if tier == converge.TierReview {
				_, err := converge.Plan(fw, report, converge.Selection{IDs: []string{f.ID}}, converge.PlanOptions{})
				if !errors.Is(err, converge.ErrNotSafe) {
					t.Fatalf("accepted selected review finding: %v", err)
				}
			}
		})
	}
}

func TestNoLogIndependentOfBroadZeroHitsAndScope(t *testing.T) {
	t.Parallel()
	fw, err := firemon.Compile(&firemon.Config{
		Vendor: firemon.VendorPaloAlto, VirtualSystem: "vsys2",
		Rules: []firemon.SecurityRuleSpec{{ID: "wide", Action: firemon.ActionPermit}},
	})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	for _, scope := range []string{"vsys2", "vsys3", ""} {
		snap := hits.Snapshot{Taken: at, Since: at.Add(-60 * 24 * time.Hour), VirtualSystem: &scope, Counters: []hits.Counter{{Rule: "wide"}}}
		r := converge.Analyze(fw, converge.Options{Hits: &snap, Now: func() time.Time { return at }})
		f, ok := r.Find("broad:wide")
		if !ok || slices.Contains(f.Reasons, converge.ReasonNoHits) != (scope == "vsys2") || r.Count(converge.CategoryNoLog) != 1 || r.Count(converge.CategoryZeroHit) != 0 {
			t.Fatalf("scope %q: %+v", scope, r)
		}
	}
}
