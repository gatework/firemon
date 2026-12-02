package cli

import (
	"strings"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/report"
)

func TestModelOnlyPolicyEvidence(t *testing.T) {
	t.Parallel()
	f := report.Firewall{
		Status:    report.StatusFullMatch,
		Rules:     []report.RuleDetail{{Rule: "42", Position: 1, Action: firemon.ActionPermit, From: []string{"trust"}}},
		Permitted: []report.Hit{{Rule: "42"}},
	}
	for _, detail := range []bool{false, true} {
		var out strings.Builder
		printDeviceWorkflow(&printer{w: &out}, f, reportView{detail: detail})
		text := out.String()
		if !strings.Contains(text, "原文") || strings.Contains(text, "rule id 42") || strings.Contains(text, "set rulebase ") {
			t.Fatalf("detail=%t: missing source must be disclosed: %s", detail, text)
		}
		if strings.Contains(text, "区域：trust") != detail || (!detail && !strings.Contains(text, "-v")) {
			t.Errorf("detail=%t: missing source should direct the operator to the parsed evidence: %s", detail, text)
		}
	}
}

func TestFullMatchCannotCertifyUnverifiedChanges(t *testing.T) {
	t.Parallel()
	f := report.Firewall{Status: report.StatusFullMatch, Plan: &design.Plan{
		Kind: design.PlanKindAccess, Status: design.StatusChange, Changes: []design.Change{design.AddRule{}},
	}}
	rep := report.Report{Status: report.StatusFullMatch, Firewalls: []report.Firewall{f}}
	got := newSearchReport(rep, true)
	if !got.NeedsReview || got.Disposition != "review_required" || got.ReviewReason == "" {
		t.Fatalf("uncertified change with a current permit: %+v", got)
	}
	if err := attachScripts(&rep, nil); err != nil || len(rep.Firewalls[0].Scripts) != 0 {
		t.Fatalf("uncertified change rendered: %v, %v", rep.Firewalls[0].Scripts, err)
	}
}
