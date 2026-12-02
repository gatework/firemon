package cli

import (
	"testing"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/report"
)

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
