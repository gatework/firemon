package cli

import (
	"fmt"
	"slices"
	"time"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/report"
)

// searchReport adds the operator's disposition to the current-policy evidence.
// A verified design may settle an indeterminate policy verdict.
type searchReport struct {
	report.Report
	WorkOrder    string    `json:"work_order,omitempty"`
	EvaluatedAt  time.Time `json:"evaluated_at,omitzero"`
	Disposition  string    `json:"disposition"`
	NeedsReview  bool      `json:"needs_review"`
	ReviewReason string    `json:"review_reason,omitempty"`
}

func newSearchReport(rep report.Report, designed bool) searchReport {
	reason := reviewReason(rep, designed)
	disposition := "change_required"
	switch {
	case reason != "":
		disposition = "review_required"
	case slices.ContainsFunc(rep.Firewalls, func(f report.Firewall) bool { return f.Plan.Ready() }):
		disposition = "verified_change"
	case rep.Settled() || rep.Status == report.StatusFullMatch:
		disposition = "no_change"
	}
	return searchReport{Report: rep, NeedsReview: reason != "", ReviewReason: reason, Disposition: disposition}
}

func (r searchReport) exit() error {
	switch r.Disposition {
	case "review_required":
		return errUndecided
	case "no_change":
		return nil
	default:
		return errNotAllowed
	}
}

// reviewReason gives the first outstanding decision for the whole ticket.
// A plan on one firewall cannot establish a missing path on another.
func reviewReason(rep report.Report, designed bool) string {
	switch {
	case len(rep.UnlocatedDomains) > 0:
		return reviewDomain
	case len(rep.ZonesNeeded) > 0:
		return reviewBridge
	case rep.Excluded.Src != "" || rep.Excluded.Dst != "":
		return reviewCoverage
	}
	for _, f := range rep.Firewalls {
		if why := firewallReview(f, designed); why != "" {
			return firewallLabel(f) + "：" + why
		}
	}
	if slices.ContainsFunc(rep.Flows, func(f report.Flow) bool {
		return f.Publication != nil && f.Publication.PlanStatus == design.NATStatusIndeterminate
	}) {
		return reviewPublicationPath
	}
	if (len(rep.Firewalls) == 0 && !rep.Settled()) || slices.ContainsFunc(rep.Flows, func(f report.Flow) bool { return f.Status == report.FlowUnlocated }) {
		return reviewPath
	}
	return ""
}

func firewallReview(f report.Firewall, designed bool) string {
	for _, c := range f.ZoneConflicts {
		if c.UnselectedVR {
			return "非默认虚拟路由 " + c.VirtualRouter + " 有网段归属依据，请补充清单绑定或用 --virtual-router 指定已确认的虚拟路由"
		}
	}
	switch {
	case len(f.ZoneConflicts) > 0:
		return reviewZoneConflict
	case f.ForwardingIssue != "":
		return "转发路径待核实：" + f.ForwardingIssue
	case f.Incomplete:
		return reviewTruncated
	case f.Unrouted != "":
		return fmt.Sprintf(reviewNoRoute, cut(f.Unrouted, false))
	}
	settled := settledByPlan(f)
	if p := f.Plan; p != nil && !settled {
		if why := natReview(p.NAT); why != "" {
			return why
		}
		switch {
		case len(p.Conflicts) > 0:
			return fmt.Sprintf(reviewDeny, p.Conflicts[0].RuleID)
		case len(p.Unknown) > 0:
			return fmt.Sprintf(reviewPlanCoverage, cut(planNote(p.Unknown[0]), false))
		case p.VerifyError != "":
			return fmt.Sprintf(reviewVerification, cut(zhReason(p.VerifyError), false))
		case !p.Verified || p.Status != design.StatusNoChange || len(p.Changes) != 0:
			return reviewMissingPlan
		}
	}
	if designed {
		if f.Status != report.StatusFullMatch && !settled {
			return reviewMissingPlan
		}
	} else if f.Status == report.StatusIndeterminate || undecided(f) {
		return reviewPolicy
	}
	return ""
}

// settledByPlan reports a verified plan without conflicts or unknown parts
// on the firewall.
func settledByPlan(f report.Firewall) bool {
	return !f.Incomplete && len(f.ZoneConflicts) == 0 && f.Plan.Ready()
}

// undecided reports a firewall where rules that cannot be evaluated
// offline may decide part of the request.
func undecided(f report.Firewall) bool {
	return f.Incomplete || len(f.Undecided) > 0 || len(f.ZoneConflicts) > 0
}

// displayedReport selects the page only for the human-readable flow table.
func (r searchReport) displayedReport() report.Report {
	rep := r.Report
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
		return fmt.Sprintf("（共 %d 个源目组合，显示第 %d/%d 页，本页 %d 对）", m.Pairs, m.Page, m.Pages, len(m.Items))
	case m != nil && m.Aggregated:
		return fmt.Sprintf("（%d 个源 × %d 个目的，共 %d 个组合，按范围汇总；--flow-page 1 查看逐对判定，共 %d 页）", m.Sources, m.Destinations, m.Pairs, m.Pages)
	default:
		return flowSummary(r.Flows)
	}
}
