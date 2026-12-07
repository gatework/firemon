package migrate_test

import (
	"slices"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/migrate"
)

func TestMigrationReviewFollowsActiveRules(t *testing.T) {
	t.Parallel()
	const source = `set rulebase default-security-rules rules intrazone-default action deny
set rulebase security rules access from any
set rulebase security rules access to any
set rulebase security rules access source any
set rulebase security rules access destination any
set rulebase security rules access service any
set rulebase security rules access application any
`
	for _, tc := range []struct {
		name, lines  string
		review       migrate.ReviewCode
		wantDisabled bool
	}{
		{"lost active permit", "action allow\nset rulebase security rules access source-user alice\n", migrate.ReviewSecurityRule, true},
		{"lost active deny", "action deny\nset rulebase security rules access source-user alice\n", migrate.ReviewSecurityRule, true},
		{"inactive rule kept disabled", "action allow\nset rulebase security rules access source-user alice\nset rulebase security rules access disabled yes\n", "", true},
		{"inspection lost", "action allow\nset rulebase security rules access profile-setting group Protect\n", migrate.ReviewInspection, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			res, _, back := translate(t, firemon.VendorPaloAlto, firemon.VendorHillstone,
				source+"set rulebase security rules access "+tc.lines, migrate.Mapping{})
			if res.NeedsReview() != (tc.review != "") {
				t.Fatalf("cutover review=%t: %+v, readback issue %q", res.NeedsReview(), res.ReviewIssues, res.ReadbackIssue)
			}
			if tc.review != "" && !containsReview(res, tc.review, "access") {
				t.Errorf("missing %q for access: %+v", tc.review, res.ReviewIssues)
			}
			it := item(res, migrate.ItemKindRule, "access")
			if len(it.Target) != 1 {
				t.Fatalf("the migration draft should retain its target: %+v", it)
			}
			rule, ok := back.Rule(it.Target[0])
			if !ok || rule.Spec().Disabled != tc.wantDisabled {
				t.Fatalf("the rendered rule should have disabled=%t: %+v", tc.wantDisabled, it)
			}
		})
	}
}

func TestMigrationReviewDistinguishesEvidenceImpact(t *testing.T) {
	t.Parallel()
	const source = `set rulebase default-security-rules rules intrazone-default action deny
set address server ip-netmask 192.0.2.10/32
`
	for _, impact := range []firemon.DiagnosticImpact{firemon.DiagnosticInformational, firemon.DiagnosticPolicy, firemon.DiagnosticForwarding} {
		t.Run(string(impact), func(t *testing.T) {
			t.Parallel()
			src, err := platform(t, firemon.VendorPaloAlto).Parse(source)
			if err != nil {
				t.Fatal(err)
			}
			src.Diagnostics = []firemon.Diagnostic{{Line: 4, Reason: "unsupported source statement", Impact: impact}}
			target, err := platform(t, firemon.VendorHillstone).MigrationTarget()
			if err != nil {
				t.Fatal(err)
			}
			res, err := migrate.Translate(src, migrate.Mapping{}, target)
			if err != nil {
				t.Fatal(err)
			}
			want := impact != firemon.DiagnosticInformational
			if res.NeedsReview() != want || containsReview(res, migrate.ReviewSourceEvidence, "line 4") != want ||
				item(res, migrate.ItemKindExternal, "line 4").Fidelity != migrate.FidelityUntranslatable {
				t.Fatalf("diagnostic %s: review issues %+v, readback issue %q", impact, res.ReviewIssues, res.ReadbackIssue)
			}
		})
	}
}

func containsReview(result migrate.Result, code migrate.ReviewCode, source string) bool {
	return slices.ContainsFunc(result.ReviewIssues, func(issue migrate.ReviewIssue) bool {
		return issue.Code == code && issue.Source == source
	})
}
