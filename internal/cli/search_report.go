package cli

import (
	"fmt"
	"slices"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/report"
)

// searchReport adds the operator's disposition to the current-policy evidence.
// A verified design may settle an indeterminate policy verdict.
type searchReport struct {
	report.Report
	NeedsReview bool `json:"needs_review"`
	reason      string
}

func newSearchReport(rep report.Report, designed bool) searchReport {
	reason := reviewReason(rep, designed)
	return searchReport{Report: rep, NeedsReview: reason != "", reason: reason}
}

func (r searchReport) exit() error {
	switch {
	case r.NeedsReview:
		return errUndecided
	case r.Status == report.StatusFullMatch || r.Settled():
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
	switch {
	case len(f.ZoneConflicts) > 0:
		return reviewZoneConflict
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
	return !f.Incomplete && len(f.ZoneConflicts) == 0 && f.Plan != nil && f.Plan.Verified && len(f.Plan.Conflicts) == 0 && len(f.Plan.Unknown) == 0
}

// undecided reports a firewall where rules that cannot be evaluated
// offline may decide part of the request.
func undecided(f report.Firewall) bool {
	return f.Incomplete || len(f.Undecided) > 0 || len(f.ZoneConflicts) > 0
}
