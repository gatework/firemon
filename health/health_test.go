package health_test

import (
	"net/netip"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/converge"

	"github.com/gatework/firemon/health"
)

func TestAssess(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		c    health.Counts
		want int
	}{
		{"clean", health.Counts{Rules: 10, Permits: 8, Objects: 20}, 100},
		{"everything ineffective", health.Counts{Rules: 10, Ineffective: 10}, 60},
		{"mixed", health.Counts{Rules: 100, Permits: 50, Objects: 200, Ineffective: 25, Broad: 10, NoLog: 25, Unused: 50, Unreadable: 2}, 76}, // 100 - 10 - 6 - 5 - 2.5 - 0.2
		{"capped at the weight", health.Counts{Rules: 1, Unreadable: 9}, 90},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := health.Assess(tt.c).Value; got != tt.want {
				t.Fatalf("got %d, want %d", got, tt.want)
			}
		})
	}
}

func TestPriorities(t *testing.T) {
	t.Parallel()
	dev := func(name string, c health.Counts) health.Device {
		return health.Device{Cluster: name, Counts: c, Score: health.Assess(c)}
	}
	devs := []health.Device{
		dev("small", health.Counts{Rules: 5, Permits: 4, Broad: 4}),             // every permit broad, but four rules
		dev("large", health.Counts{Rules: 500, Permits: 400, Ineffective: 180}), // 36% of a large rulebase
		dev("clean", health.Counts{Rules: 10}),
	}
	got := health.Priorities(devs, 5)
	if len(got) != 2 || got[0].Cluster != "large" || got[0].Worst.Factor != health.FactorIneffective || got[0].Affected != 180 || got[1].Cluster != "small" {
		t.Fatalf("%+v", got)
	}
}

func TestNoScoreForIncompleteOrEmptyPolicy(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		rules []firemon.SecurityRuleSpec
		gaps  []firemon.Diagnostic
		cut   []string
		want  string
	}{
		{nil, nil, nil, "no_rules"},
		{[]firemon.SecurityRuleSpec{{ID: "one", Action: firemon.ActionPermit}}, []firemon.Diagnostic{{Reason: "incomplete", Impact: firemon.DiagnosticPolicy}}, nil, "incomplete_configuration"},
		{[]firemon.SecurityRuleSpec{{ID: "one", Action: firemon.ActionPermit}}, nil, []string{"one"}, "incomplete_analysis"},
	} {
		fw, err := firemon.Compile(&firemon.Config{Vendor: firemon.VendorPaloAlto, Rules: tc.rules, Diagnostics: tc.gaps})
		if err != nil {
			t.Fatal(err)
		}
		rep := converge.Analyze(fw, converge.Options{})
		rep.Incomplete = tc.cut
		c := health.CountsOf(fw, rep)
		if c.ScoreReason() != tc.want || health.Assess(c) != nil {
			t.Fatalf("%s: %+v", tc.want, c)
		}
		if p := health.Priorities([]health.Device{{Counts: c, Score: health.Assess(c)}}, 10); len(p) != 0 {
			t.Fatalf("unscored target ranked: %+v", p)
		}
	}
}

func TestCountsUseDistinctRulePositionsAndObjects(t *testing.T) {
	t.Parallel()
	fw, err := firemon.Compile(&firemon.Config{
		Vendor: firemon.VendorPaloAlto,
		Addresses: []firemon.Address{
			{Name: "used", Entries: []firemon.AddressEntry{firemon.HostEntry(netip.MustParseAddr("192.0.2.1"))}},
			{Name: "empty-unused"}, {Name: "builtin", Predefined: true},
		},
		Rules: []firemon.SecurityRuleSpec{
			{ID: "repeat", Action: firemon.ActionPermit, Disabled: true},
			{ID: "repeat", Action: firemon.ActionPermit, Disabled: true},
			{ID: "repeat", Action: firemon.ActionPermit, Source: []firemon.AddressRef{firemon.NamedAddress("used")}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	rep := converge.Analyze(fw, converge.Options{})
	// A second category describing the first rule must not charge it twice.
	rep.Findings = append(rep.Findings, converge.Finding{Category: converge.CategoryNeverMatches, Rules: []string{"repeat"}, RuleNumber: 1, Tier: converge.TierSafe})
	c := health.CountsOf(fw, rep)
	if c.Ineffective != 2 || c.NoLog != 1 || c.Safe != 3 || c.Objects != 2 || c.Unused != 1 || c.Empty != 1 || c.UnusedAndEmpty != 1 {
		t.Fatalf("incorrect identity counts: %+v", c)
	}
	score := health.Assess(c)
	for _, d := range score.Deductions {
		if d.Factor == health.FactorUnused && d.Points != 5 {
			t.Errorf("overlapping object findings charged twice: %+v", d)
		}
	}
}
