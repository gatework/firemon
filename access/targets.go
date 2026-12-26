package access

import (
	"cmp"
	"context"
	"errors"
	"slices"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
)

// EvaluateTargets evaluates a service union on a single baseline. The targets
// replace the request's service and application selectors.
func (a *Analyzer) EvaluateTargets(ctx context.Context, base query.Request, targets []firemon.ServiceTarget) (Assessment, error) {
	p, err := a.analyzeTargets(ctx, base, nil, targets)
	return p.Assessment, err
}

// PlanTargets verifies each independent target and then replays their combined
// device changes from the original baseline, including unchanged hops.
func (a *Analyzer) PlanTargets(ctx context.Context, base design.Intent, targets []firemon.ServiceTarget) (Proposal, error) {
	return a.analyzeTargets(ctx, base.Request(time.Time{}), &base, targets)
}

func (a *Analyzer) analyzeTargets(ctx context.Context, base query.Request, intent *design.Intent, targets []firemon.ServiceTarget) (Proposal, error) {
	fixed, at, err := a.at(ctx, base.At)
	if err != nil {
		return Proposal{}, err
	}
	if len(targets) == 0 {
		return Proposal{}, query.ErrEmptyRequest
	}
	if len(targets) > maxScopeProofs {
		return Proposal{}, errors.New("access: too many independent service targets")
	}
	if len(targets) > 1 && intent != nil && intent.NAT != nil {
		return Proposal{}, errors.New("access: a NAT publication requires a single service target")
	}
	base.At = at
	ctx = query.WithWorkBudget(ctx, 0)
	var parts []requestPart
	var union *[]requestPart
	if len(targets) > 1 && intent != nil {
		union = &parts
	}
	rows := make([]Proposal, 0, len(targets))
	for _, target := range targets {
		var desired *design.Intent
		if intent != nil {
			v := intent.WithTarget(target)
			desired = &v
		}
		row, err := fixed.analyzeAt(ctx, base.WithTarget(target), desired, union)
		if err != nil {
			return Proposal{}, err
		}
		if len(targets) == 1 {
			return row, nil
		}
		rows = append(rows, row)
	}
	return fixed.joinTargets(ctx, base, intent, targets, rows, parts)
}

// Never reevaluate the current decision on an intermediate, proposed policy.
// Only device-local plan construction is sequential. Attribution stays with
// the original target, even if two targets overlap at the transport layer.
func (a *Analyzer) joinTargets(ctx context.Context, base query.Request, intent *design.Intent, targets []firemon.ServiceTarget, rows []Proposal, parts []requestPart) (Proposal, error) {
	var out Proposal
	trace := inventory.Trace{At: base.At}
	byCluster := make(map[string]int)
	var flows []Flow
	matrix := *rows[0].FlowMatrix
	matrix.Items = nil
	var issue ReviewIssue
	for _, row := range rows {
		if row.NeedsReview && issue.Code == "" {
			issue = row.ReviewReason
		}
		appendTargetTrace(&trace, byCluster, row.Trace)
		flows = append(flows, row.Flows...)
		matrix.Items = append(matrix.Items, row.FlowMatrix.Items...)
	}
	var combined planCoverage
	if intent != nil {
		out.Intent = intent.WithTarget(firemon.ServiceTarget{})
		var err error
		if !slices.ContainsFunc(rows, missingTargetProof) {
			combined, err = scopePlans(ctx, a.inventory, parts, true)
			if err != nil {
				return Proposal{}, err
			}
		}
		if !allUsable(combined.plans) || query.WorkExhausted(ctx) {
			issue.Code = MergedPlanCoverage
		} else {
			out.Plans = combined.plans
		}
	}
	fws := make(map[string]*firemon.Firewall)
	for _, c := range trace.Crossings {
		fws[c.Cluster] = a.inventory.Firewall(c.Cluster)
	}
	out.Assessment = Build(a.options.Input.Notes, trace, fws, out.Plans).WithFlows(flows)
	matrix.SummaryItems = len(flows)
	out.FlowMatrix = &matrix
	out.Request = base.WithTarget(firemon.ServiceTarget{})
	out.Request.Resolved = rows[0].Request.Resolved
	out.Request.RequireResolvedDomains = rows[0].Request.RequireResolvedDomains
	out.Targets = slices.Clone(targets)
	out.EvaluatedAt = rows[0].EvaluatedAt
	out.Verdict = out.packetVerdict()
	for _, row := range rows {
		mergeTargetEvidence(&out.Assessment, row.Assessment)
	}
	out.Trace.Verdict = out.Verdict
	setDisposition(&out.Assessment, intent != nil)
	if issue.Code != "" {
		out.NeedsReview, out.Disposition, out.ReviewReason = true, ReviewRequired, issue
	}
	if intent != nil {
		if err := resolveTargets(ctx, &out, rows, combined); err != nil {
			return Proposal{}, err
		}
	}
	return out, ctx.Err()
}

func withholdTargets(out *Proposal, rows []Proposal) {
	out.Plans, out.Resolutions = nil, nil
	out.Disposition, out.NeedsReview = ReviewRequired, true
	if out.ReviewReason.Code == "" {
		out.ReviewReason.Code = MergedPlanCoverage
	}
	for i := range out.Firewalls {
		f := &out.Firewalls[i]
		f.Plan, f.Planned, f.Risks, f.ChangeScopes = nil, nil, nil, nil
	}
	out.Devices = deviceViews(out.Assessment)
	for _, row := range rows {
		out.Resolutions = append(out.Resolutions, unresolvedRequest(out.Assessment, row.Request)...)
	}
}

// A fleet-wide gap or an unscoped failure cannot justify partial delivery.
func missingTargetProof(row Proposal) bool {
	return row.NeedsReview && (len(row.PendingScopes) == 0 || len(row.CoverageGaps) > 0 ||
		len(row.MissingConfigurations) > 0 || slices.ContainsFunc(row.PendingScopes, func(scope Scope) bool { return scope.Code == ScopeLimit }))
}

// Recompute rule identifiers against the combined device plans. Each accepted
// slice retains its own trace. Rejected slices never supply a change scope.
func resolveTargets(ctx context.Context, out *Proposal, rows []Proposal, combined planCoverage) error {
	if query.WorkExhausted(ctx) || slices.ContainsFunc(rows, missingTargetProof) ||
		(out.NeedsReview && len(combined.pending) == 0) {
		withholdTargets(out, rows)
		return nil
	}
	out.Resolutions = nil
	out.PendingScopes = combined.pending
	out.pending = pendingOf(combined.pendingParts)
	if len(combined.pending) > 0 {
		out.NeedsReview, out.Disposition = true, ReviewRequired
		if out.ReviewReason.Code == "" {
			out.ReviewReason = combined.pending[0].ReviewIssue
		}
	}
	for _, row := range rows {
		if row.NoFirewallTraversal() {
			out.Resolutions = append(out.Resolutions, row.Resolutions...)
		}
	}
	rules := make(map[string][]PlannedRule)
	for _, f := range out.Firewalls {
		rules[f.Cluster] = f.Planned
	}
	for _, part := range combined.parts {
		if part.issue.Code != "" {
			out.Resolutions = append(out.Resolutions, Resolution{Scope: part.display(), Strategy: ReviewNeeded})
			continue
		}
		coverage := planCoverage{changed: make(map[string][]requestPart)}
		for _, target := range scopeTargets(part.request, part.trace) {
			if !coverage.recordCoverage(part.request, part.trace, target, rules) {
				withholdTargets(out, rows)
				return nil
			}
		}
		coverage.recordChanges(&out.Assessment)
		report := out.Assessment
		report.Trace = part.trace
		report.PendingScopes = nil
		entries, err := resolutions(ctx, report, part.request, coverage, false)
		if err != nil {
			return err
		}
		out.Resolutions = append(out.Resolutions, entries...)
	}
	for _, f := range out.Firewalls {
		if f.Plan.Ready() && len(f.ChangeScopes) == 0 {
			withholdTargets(out, rows)
			break
		}
	}
	return nil
}

func mergeTargetEvidence(out *Assessment, row Assessment) {
	if row.Verdict == query.VerdictIndeterminate {
		out.Verdict = query.VerdictIndeterminate
	}
	out.PendingScopes = append(out.PendingScopes, row.PendingScopes...)
	out.BridgeChecks = append(out.BridgeChecks, row.BridgeChecks...)
	out.MissingConfigurations = row.MissingConfigurations
	out.Resolutions = append(out.Resolutions, row.Resolutions...)
	for i := range out.Firewalls {
		dst := &out.Firewalls[i]
		dst.FlowCounts.Aggregated = out.FlowMatrix.Aggregated
		for _, fw := range row.Firewalls {
			if fw.Cluster != dst.Cluster {
				continue
			}
			for j := range dst.Rules {
				d := &dst.Rules[j]
				for _, r := range fw.Rules {
					if d.RuleID == r.RuleID {
						d.MatchedRequests = append(d.MatchedRequests, r.MatchedRequests...)
					}
				}
			}
		}
	}
}

// appendTargetTrace combines reporting evidence only. Coverage and forwarding
// calculations always use the individual traces above.
func appendTargetTrace(dst *inventory.Trace, byCluster map[string]int, src inventory.Trace) {
	dst.Domains = src.Domains
	dst.CoverageGaps = appendUnique(dst.CoverageGaps, src.CoverageGaps)
	dst.Excluded.Src = dst.Excluded.Src.Union(src.Excluded.Src)
	dst.Excluded.Dst = dst.Excluded.Dst.Union(src.Excluded.Dst)
	dst.UnlocatedDomains = append(dst.UnlocatedDomains, src.UnlocatedDomains...)
	dst.ZoneGaps = append(dst.ZoneGaps, src.ZoneGaps...)
	dst.Inside = append(dst.Inside, src.Inside...)
	dst.Ambiguous = appendUnique(dst.Ambiguous, src.Ambiguous)
	dst.ZonesNeeded = appendUnique(dst.ZonesNeeded, src.ZonesNeeded)
	dst.SharedProtection = appendUnique(dst.SharedProtection, src.SharedProtection)
	dst.BridgeAssumed = appendUnique(dst.BridgeAssumed, src.BridgeAssumed)
	for _, c := range src.Crossings {
		i, ok := byCluster[c.Cluster]
		if !ok {
			byCluster[c.Cluster] = len(dst.Crossings)
			dst.Crossings = append(dst.Crossings, ownedCrossing(c))
			continue
		}
		v := &dst.Crossings[i]
		v.Src, v.Dst = v.Src.Union(c.Src), v.Dst.Union(c.Dst)
		if !slices.EqualFunc(v.Basis, c.Basis, sameBasis) {
			v.Basis = append(v.Basis, c.Basis...)
		}
		v.Inside = append(v.Inside, c.Inside...)
		v.ZonesNeeded = v.ZonesNeeded || c.ZonesNeeded
		v.Unplaced = v.Unplaced || c.Unplaced
		v.CoverageGap = cmp.Or(v.CoverageGap, c.CoverageGap)
		v.Verdict = targetVerdict(v.Verdict, c.Verdict)
		v.Paths = append(v.Paths, c.Paths...)
		v.Upstream = append(v.Upstream, c.Upstream...)
		v.Crossed = append(v.Crossed, c.Crossed...)
		v.Parts = append(v.Parts, c.Parts...)
		v.ZoneGaps = append(v.ZoneGaps, c.ZoneGaps...)
		v.ZoneConflicts = append(v.ZoneConflicts, c.ZoneConflicts...)
		v.Discarded = append(v.Discarded, c.Discarded...)
		v.Dropped = append(v.Dropped, c.Dropped...)
		v.Unrouted = v.Unrouted.Union(c.Unrouted)
		v.ForwardingIssue = cmp.Or(v.ForwardingIssue, c.ForwardingIssue)
		v.Incomplete = v.Incomplete || c.Incomplete
	}
}

// Own growable slices once so appending later targets neither aliases the
// first row nor recopies the entire accumulated trace on each iteration.
func ownedCrossing(c inventory.Crossing) inventory.Crossing {
	c.Basis = slices.Clone(c.Basis)
	c.Inside = slices.Clone(c.Inside)
	c.Paths = slices.Clone(c.Paths)
	c.Upstream = slices.Clone(c.Upstream)
	c.Crossed = slices.Clone(c.Crossed)
	c.Parts = slices.Clone(c.Parts)
	c.ZoneGaps = slices.Clone(c.ZoneGaps)
	c.ZoneConflicts = slices.Clone(c.ZoneConflicts)
	c.Discarded = slices.Clone(c.Discarded)
	c.Dropped = slices.Clone(c.Dropped)
	return c
}

func sameBasis(a, b inventory.Basis) bool {
	return a.Source == b.Source && a.Zone == b.Zone && a.VirtualRouter == b.VirtualRouter &&
		a.Ownership == b.Ownership && a.Addresses.Equal(b.Addresses) && slices.Equal(a.Networks, b.Networks)
}

func appendUnique[T comparable](dst, src []T) []T {
	if len(dst) == 0 {
		return slices.Clone(src)
	}
	if slices.Equal(dst, src) {
		return dst
	}
	for _, item := range src {
		if !slices.Contains(dst, item) {
			dst = append(dst, item)
		}
	}
	return dst
}

func targetVerdict(a, b query.Verdict) query.Verdict {
	switch {
	case a == b || b == query.VerdictUnset:
		return a
	case a == query.VerdictUnset:
		return b
	case a == query.VerdictIndeterminate || b == query.VerdictIndeterminate:
		return query.VerdictIndeterminate
	default:
		return query.VerdictPartial
	}
}
