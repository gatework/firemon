package migrate_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/migrate"
)

func TestMigrationRejectsUnresolvedInlineService(t *testing.T) {
	t.Parallel()
	const source = `rule id 3
  action permit
  src-addr "Any"
  dst-addr "Any"
  service-rule unexpected
exit
`
	res, _, back := translate(t, firemon.VendorHillstone, firemon.VendorPaloAlto, source, migrate.Mapping{})
	it := item(res, migrate.ItemKindRule, "3")
	if !res.NeedsReview() || it.Fidelity != migrate.FidelityUntranslatable || len(it.Target) != 1 {
		t.Fatalf("unread rule was lost: %+v", it)
	}
	if r, ok := back.Rule(it.Target[0]); !ok || !r.Spec().Disabled {
		t.Fatalf("unread service became active: %+v", r)
	}
}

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

func TestMigrationReviewsNativeTreatment(t *testing.T) {
	t.Parallel()
	const base = "set rulebase default-security-rules rules intrazone-default action deny\n"
	for _, action := range []string{"drop", "reset-client", "reset-server", "reset-both"} {
		res, _, target := translate(t, firemon.VendorPaloAlto, firemon.VendorHillstone,
			base+"set rulebase security rules block action "+action+"\n", migrate.Mapping{})
		it := item(res, migrate.ItemKindRule, "block")
		if !containsReview(res, migrate.ReviewSecurityRule, "block") || it.Fidelity != migrate.FidelityApproximate {
			t.Errorf("unverified %s response: %+v", action, it)
		}
		if len(target.Rules()) != 1 || target.Rules()[0].Action() != firemon.ActionDeny || target.Rules()[0].Ignored() {
			t.Errorf("target lost active deny for %s", action)
		}
	}
	res, _, _ := translate(t, firemon.VendorPaloAlto, firemon.VendorHillstone,
		base+"set rulebase default-security-rules rules interzone-default action drop\n", migrate.Mapping{})
	if !containsReview(res, migrate.ReviewDefaultAction, "interzone") {
		t.Errorf("lost default denial response: %+v", res.ReviewIssues)
	}

	const rule = "rule id 1\n  src-addr Any\n  dst-addr Any\n  service Any\n  action "
	for _, line := range []string{"reject", "permit\n  session-limit 1", "unknown"} {
		res, _, target := translate(t, firemon.VendorHillstone, firemon.VendorPaloAlto, rule+line+"\nexit\n", migrate.Mapping{})
		it := item(res, migrate.ItemKindRule, "1")
		if !containsReview(res, migrate.ReviewSecurityRule, "1") || it.Fidelity == migrate.FidelityExact {
			t.Errorf("unverified treatment %q: %+v", line, it)
		}
		if line != "reject" && len(it.Target) > 0 {
			if r, ok := target.Rule(it.Target[0]); !ok || !r.Ignored() {
				t.Errorf("untranslatable %q is active on the target", line)
			}
		}
	}
}

func TestMigrationReportsLostTagsAndNativeScope(t *testing.T) {
	t.Parallel()
	const raw = `set address web ip-netmask 192.0.2.10
set address web tag critical
set rulebase security rules access tag critical
set rulebase security rules access action allow
set rulebase security rules access destination web
`
	src, err := platform(t, firemon.VendorPaloAlto).Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	web := firemon.ObjectRef{Kind: firemon.ObjectKindAddress, Name: "web"}
	src.Declarations = &firemon.Declarations{
		Shared:       []firemon.SharedDeclaration{{ObjectRef: web, Shadowed: true}},
		Unrestorable: []firemon.ObjectRef{{Kind: firemon.ObjectKindService, Name: "custom"}},
	}
	target, err := bootstrap.MigrationTarget(platform(t, firemon.VendorHillstone))
	if err != nil {
		t.Fatal(err)
	}
	res, err := migrate.Translate(src, migrate.Mapping{}, target)
	if err != nil {
		t.Fatal(err)
	}
	for _, loss := range []migrate.Item{item(res, migrate.ItemKindAddress, "web"), item(res, migrate.ItemKindRule, "access")} {
		if loss.Fidelity < migrate.FidelityApproximate || !strings.Contains(loss.Reason, "tags") {
			t.Errorf("native tag loss not reported: %+v", loss)
		}
	}
	if !containsReview(res, migrate.ReviewSourceEvidence, "address web") || !containsReview(res, migrate.ReviewSourceEvidence, "service custom") {
		t.Errorf("native scope omitted: %+v", res.ReviewIssues)
	}
}
