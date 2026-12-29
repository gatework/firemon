package cli

import (
	"fmt"

	"github.com/gatework/firemon/access"
)

// searchReport adds the operator's disposition to the current-policy evidence.
// A verified design may settle an indeterminate policy verdict.
type searchReport struct {
	access.Assessment
	DecisionDetails  []access.DecisionDetail `json:"decision_details,omitempty"`
	DetailsTruncated bool                    `json:"decision_details_truncated,omitempty"`
	EvaluationMode   string                  `json:"evaluation_mode"`
	WorkOrder        string                  `json:"work_order,omitempty"`
	ReviewReason     string                  `json:"review_reason,omitempty"`
}

func evaluationMode(strict bool) string {
	if strict {
		return "strict"
	}
	return "inferred"
}

func newSearchReport(assessment access.Assessment) searchReport {
	return searchReport{EvaluationMode: evaluationMode(assessment.Request.Strict), Assessment: assessment, ReviewReason: issueText(assessment.ReviewReason)}
}

func (r searchReport) exit() error {
	switch r.Disposition {
	case access.ReviewRequired:
		return errUndecided
	case access.NoChange:
		return nil
	case access.ChangeRequired, access.VerifiedChange:
		return errFindings
	}
	return errUndecided
}

func firewallReview(f access.ClusterAssessment, designed bool) string {
	return issueText(f.ReviewIssue(designed))
}

// settledByPlan reports a verified plan without conflicts or unknown parts
// on the firewall.
func settledByPlan(f access.ClusterAssessment) bool {
	return !f.Incomplete && len(f.ZoneConflicts) == 0 && f.Plan.Ready()
}

// undecided reports a firewall where rules that cannot be evaluated
// offline may decide part of the request.
func undecided(f access.ClusterAssessment) bool {
	return f.Incomplete || len(f.Undecided) > 0 || len(f.ZoneConflicts) > 0
}

// displayedReport selects the page only for the human-readable flow table.
func (r searchReport) displayedReport() access.Assessment {
	rep := r.Assessment
	if m := r.FlowMatrix; m != nil && m.Page > 0 {
		rep.Flows = m.Items
	}
	return rep
}

func (r searchReport) flowSummary() string {
	m := r.FlowMatrix
	switch {
	case m != nil && m.Page > m.Pages && m.Page > 0:
		return fmt.Sprintf("（共 %d 个源目组合，所选第 %d 页为空，共 %d 页）", m.Pairs, m.Page, m.Pages)
	case m != nil && m.Page > 0:
		if len(r.Targets) > 1 {
			return fmt.Sprintf("（共 %d 个源目组合，显示第 %d/%d 页，本页 %d 对，%d 条流）", m.Pairs, m.Page, m.Pages, len(m.Items)/len(r.Targets), len(m.Items))
		}
		return fmt.Sprintf("（共 %d 个源目组合，显示第 %d/%d 页，本页 %d 对）", m.Pairs, m.Page, m.Pages, len(m.Items))
	case m != nil && m.Aggregated:
		return fmt.Sprintf("（%d 个源 × %d 个目的，共 %d 个组合，按范围汇总；--flow-page 1 查看逐对判定，共 %d 页）", m.Sources, m.Destinations, m.Pairs, m.Pages)
	default:
		return flowSummary(r.Flows)
	}
}
