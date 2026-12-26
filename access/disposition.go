package access

import (
	"cmp"
	"slices"
	"strings"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
)

// Disposition describes the whole ticket after considering placement and policy evidence.
type Disposition string

// Ticket dispositions after evaluation and optional planning.
const (
	NoChange       Disposition = "no_change"
	ChangeRequired Disposition = "change_required"
	VerifiedChange Disposition = "verified_change"
	ReviewRequired Disposition = "review_required"
)

// IssueCode identifies why a request or member lacks a complete proof.
type IssueCode string

// Distinct causes of incomplete evaluation or change proof.
const (
	UnlocatedDomain          IssueCode = "unlocated_domain"
	BridgeZones              IssueCode = "unknown_bridge_zones"
	UnknownOwnership         IssueCode = "unknown_ownership"
	AmbiguousOwnership       IssueCode = "ambiguous_ownership"
	UnlocatedPath            IssueCode = "unlocated_path"
	UnselectedRouter         IssueCode = "unselected_virtual_router"
	ZoneConflictEvidence     IssueCode = "conflicting_zones"
	Forwarding               IssueCode = "unresolved_forwarding"
	Truncated                IssueCode = "evaluation_truncated"
	PolicyDiscard            IssueCode = "policy_route_discard"
	Unrouted                 IssueCode = "unrouted"
	UncertainNAT             IssueCode = "uncertain_nat"
	PublicationPath          IssueCode = "unverified_publication"
	NATDesign                IssueCode = "unverified_nat_plan"
	UncertainPolicy          IssueCode = "uncertain_policy"
	DenyConflict             IssueCode = "deny_conflict"
	UnknownPlanCoverage      IssueCode = "unknown_plan_coverage"
	VerificationFailed       IssueCode = "verification_failed"
	MissingPlan              IssueCode = "missing_verified_plan"
	ScopeLimit               IssueCode = "scope_limit"
	AddressFamily            IssueCode = "address_family_mismatch"
	MergedPlanCoverage       IssueCode = "unverified_merged_plan"
	SharedArrival            IssueCode = "shared_arrival"
	UnsupportedVirtualSystem IssueCode = "unsupported_virtual_system_change"
	IncompleteEvidence       IssueCode = "incomplete_evidence"
	MissingConfigurations    IssueCode = "missing_configurations"
)

// ReviewIssue carries the reason code and the device evidence behind it.
// A zero code means no review is outstanding.
type ReviewIssue struct {
	ClusterID string             `json:"reason_cluster_id,omitempty"`
	Code      IssueCode          `json:"reason,omitempty"`
	Detail    string             `json:"reason_detail,omitempty"`
	Member    string             `json:"reason_member,omitempty"`
	NAT       *design.NATOutcome `json:"nat_issue,omitempty"`
}

func setDisposition(a *Assessment, designed bool) {
	a.ReviewReason = a.ticketIssue(designed)
	a.NeedsReview = a.ReviewReason.Code != ""
	switch {
	case a.NeedsReview:
		a.Disposition = ReviewRequired
	case slices.ContainsFunc(a.Firewalls, func(f ClusterAssessment) bool { return f.Plan.Ready() }):
		a.Disposition = VerifiedChange
	case a.NoFirewallTraversal() || a.Status == StatusFullMatch:
		a.Disposition = NoChange
	default:
		a.Disposition = ChangeRequired
	}
}

func (r Assessment) ticketIssue(designed bool) ReviewIssue {
	switch {
	case len(r.CoverageGaps) > 0:
		gap := r.CoverageGaps[0]
		if gap.Reason == inventory.EvaluationLimit {
			return ReviewIssue{Code: ScopeLimit, Detail: gap.Detail}
		}
		return ReviewIssue{Code: IncompleteEvidence, Member: gap.Member, ClusterID: gap.ClusterID, Detail: cmp.Or(gap.Detail, gap.Reason)}
	case len(r.UnlocatedDomains) > 0:
		return ReviewIssue{Code: UnlocatedDomain}
	case len(r.ZonesNeeded) > 0:
		return ReviewIssue{Code: BridgeZones, Detail: strings.Join(r.ZonesNeeded, ", ")}
	case r.Excluded.Src != "" || r.Excluded.Dst != "":
		return ReviewIssue{Code: UnknownOwnership}
	}
	for _, fw := range r.Firewalls {
		if issue := fw.ReviewIssue(designed); issue.Code != "" {
			issue.Member = Device(fw).Label()
			return issue
		}
	}
	if slices.ContainsFunc(r.Flows, func(flow Flow) bool {
		return flow.Publication != nil && flow.Publication.PlanStatus == design.NATStatusIndeterminate
	}) {
		return ReviewIssue{Code: PublicationPath}
	}
	if len(r.Firewalls) == 0 && !r.NoFirewallTraversal() || slices.ContainsFunc(r.Flows, func(flow Flow) bool { return flow.Status == FlowUnlocated }) {
		return ReviewIssue{Code: UnlocatedPath}
	}
	return ReviewIssue{}
}

// ReviewIssue identifies a gap in the current policy or the requested change proof.
func (f ClusterAssessment) ReviewIssue(designed bool) ReviewIssue {
	for _, conflict := range f.ZoneConflicts {
		if conflict.UnselectedVR {
			return ReviewIssue{Code: UnselectedRouter, Detail: conflict.VirtualRouter}
		}
	}
	switch {
	case len(f.ZoneConflicts) > 0:
		return ReviewIssue{Code: ZoneConflictEvidence}
	case f.ForwardingIssue != "":
		return ReviewIssue{Code: Forwarding, Detail: f.ForwardingIssue}
	case f.Incomplete:
		return ReviewIssue{Code: Truncated}
	case len(f.Discarded) > 0:
		return ReviewIssue{Code: PolicyDiscard, Detail: f.Discarded[0].PolicyRoute}
	case f.Unrouted != "":
		return ReviewIssue{Code: Unrouted, Detail: f.Unrouted}
	}
	if p := f.Plan; p != nil && !VerifiedMemberPlan(p) {
		if p.VirtualSystem != "" && p.Status == design.StatusChange {
			return ReviewIssue{Code: UnsupportedVirtualSystem, Detail: p.VirtualSystem}
		}
		if n := p.NAT; n != nil && (n.Status == design.NATStatusNeedsAddress || n.Status == design.NATStatusConflict || n.Status == design.NATStatusIndeterminate) {
			return ReviewIssue{Code: NATDesign, NAT: n}
		}
		switch {
		case len(p.Conflicts) != 0:
			return ReviewIssue{Code: DenyConflict, Detail: p.Conflicts[0].RuleID}
		case len(p.Unknown) != 0:
			return ReviewIssue{Code: UnknownPlanCoverage, Detail: p.Unknown[0]}
		case p.VerifyError != "":
			return ReviewIssue{Code: VerificationFailed, Detail: p.VerifyError}
		case !VerifiedMemberPlan(p):
			return ReviewIssue{Code: MissingPlan}
		}
	}
	if designed && f.Status != StatusFullMatch && !f.Plan.Ready() {
		return ReviewIssue{Code: MissingPlan}
	}
	if !designed && (f.Status == StatusIndeterminate || len(f.Undecided) > 0) {
		return ReviewIssue{Code: UncertainPolicy}
	}
	return ReviewIssue{}
}

// packetVerdict combines independent client flows after evaluating all participating hops.
func (r Assessment) packetVerdict() query.Verdict {
	var permitted, denied bool
	for _, flow := range r.Flows {
		switch flow.policyVerdict() {
		case query.VerdictIndeterminate:
			return query.VerdictIndeterminate
		case query.VerdictAllowed:
			permitted = true
		case query.VerdictDenied:
			denied = true
		case query.VerdictPartial:
			permitted, denied = true, true
		case query.VerdictUnset:
		}
	}
	switch {
	case permitted && denied:
		return query.VerdictPartial
	case permitted:
		return query.VerdictAllowed
	case denied:
		return query.VerdictDenied
	case r.NoFirewallTraversal():
		return query.VerdictUnset
	default:
		return query.VerdictIndeterminate
	}
}
