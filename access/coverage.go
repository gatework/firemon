package access

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// VerifiedMemberPlan reports a certified change or a verified unchanged member.
func VerifiedMemberPlan(p *design.Plan) bool {
	return p != nil && p.VirtualSystem == "" && p.Ready() || p != nil && p.Status == design.StatusNoChange && p.Verified && len(p.Changes)+len(p.Unknown)+len(p.Conflicts) == 0
}

// scopeIssue inspects every crossing of this exact request, including the
// downstream arrival of translated packets. Permitting one hop is insufficient.
func scopeIssue(t inventory.Trace, plans []inventory.ClusterPlan, designed bool) ReviewIssue {
	switch {
	case len(t.CoverageGaps) > 0:
		gap := t.CoverageGaps[0]
		if gap.Reason == inventory.EvaluationLimit {
			return ReviewIssue{Code: ScopeLimit, Detail: gap.Detail}
		}
		return ReviewIssue{Code: IncompleteEvidence, Member: gap.Member, ClusterID: gap.ClusterID, Detail: cmp.Or(gap.Detail, gap.Reason)}
	case len(t.UnlocatedDomains) > 0:
		return ReviewIssue{Code: UnlocatedDomain}
	case len(t.Ambiguous) > 0 && (t.Verdict == query.VerdictPartial || designed && slices.ContainsFunc(plans, func(cp inventory.ClusterPlan) bool { return cp.Plan.Ready() })):
		return ReviewIssue{Code: AmbiguousOwnership}
	case len(t.ZonesNeeded) > 0:
		return ReviewIssue{Code: BridgeZones, Detail: strings.Join(t.ZonesNeeded, ", ")}
	case !t.Excluded.Src.IsEmpty() && !t.Excluded.Dst.IsEmpty():
		return ReviewIssue{Code: UnknownOwnership}
	case len(t.Crossings) == 0 && len(t.Inside) == 0:
		return ReviewIssue{Code: UnlocatedPath}
	}
	for _, c := range t.Crossings {
		switch {
		case c.ForwardingIssue != "":
			return ReviewIssue{Code: Forwarding, Detail: c.ForwardingIssue}
		case c.Incomplete:
			return ReviewIssue{Code: Truncated}
		case len(c.ZoneConflicts) > 0:
			return ReviewIssue{Code: ZoneConflictEvidence}
		case len(c.Discarded) > 0:
			return ReviewIssue{Code: PolicyDiscard, Detail: c.Discarded[0].PolicyRoute}
		case !c.Unrouted.IsEmpty():
			return ReviewIssue{Code: Unrouted, Detail: c.Unrouted.String()}
		}
		for _, path := range c.Paths {
			if len(path.NATUncertain) > 0 {
				return ReviewIssue{Code: UncertainNAT}
			}
		}
		if !designed {
			if c.Verdict == query.VerdictIndeterminate {
				return ReviewIssue{Code: UncertainPolicy}
			}
			continue
		}
		i := slices.IndexFunc(plans, func(p inventory.ClusterPlan) bool { return p.Cluster == c.Cluster })
		if i < 0 {
			return ReviewIssue{Code: MissingPlan}
		}
		if p := plans[i].Plan; !VerifiedMemberPlan(p) {
			if why := (ClusterAssessment{Plan: p}).ReviewIssue(true); why.Code != "" {
				return why
			}
			return ReviewIssue{Code: MissingPlan}
		}
	}
	return ReviewIssue{}
}

func verifySlices(ctx context.Context, inv *inventory.Inventory, req query.Request, tr inventory.Trace, in intake.Request, intent design.Intent, plans []inventory.ClusterPlan, designed bool) ([]requestPart, error) {
	var parts []requestPart
	for _, r := range applicationRequests(req) {
		parts = append(parts, requestSlices(r, tr, in)...)
	}
	for i := range parts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		part := &parts[i]
		switch {
		case part.issue.Code != "" || i >= maxScopeProofs || query.WorkExhausted(ctx):
			part.issue = ReviewIssue{Code: ScopeLimit}
			part.currentUnknown = true
			part.trace = tr
			continue
		case len(part.request.DstDomains) == 0 && !part.space.Src.SharesFamily(part.space.Dst):
			part.issue = ReviewIssue{Code: AddressFamily}
			part.currentUnknown = true
			continue
		case part.request.Src.Equal(req.Src) && part.request.Dst.Equal(req.Dst) && part.request.Service.Equal(req.Service) && slices.Equal(part.request.DstDomains, req.DstDomains) && slices.Equal(part.request.Applications, req.Applications):
			part.trace, part.plans = tr, plans
		default:
			loc, err := inv.LocateContext(ctx, part.request)
			if err != nil {
				return nil, err
			}
			part.trace = loc
			if designed && scopeIssue(loc, nil, false).Code != UnknownOwnership && len(loc.Crossings) > 0 {
				local := intent
				local.Src, local.Dst, local.Service, local.DstDomains = part.request.Src, part.request.Dst, part.request.Service, part.request.DstDomains
				local.Applications = part.request.Applications
				part.plans, err = inv.PlanTraceContext(ctx, loc, local)
				if err != nil {
					return nil, err
				}
			}
		}
		part.issue = scopeIssue(part.trace, part.plans, designed)
		part.currentUnknown = scopeIssue(part.trace, nil, false).Code != ""
		if part.issue.Code == "" {
			var check planCoverage
			for _, target := range scopeTargets(part.request, part.trace) {
				if !check.recordCoverage(part.request, part.trace, target, nil) {
					part.issue = ReviewIssue{Code: UnlocatedPath}
					part.currentUnknown = true
					break
				}
			}
		}
	}
	return parts, nil
}

type planCoverage struct {
	// parts retains both settled and withheld proof inputs until independent
	// service targets have been checked together on their original baseline.
	parts        []requestPart
	plans        []inventory.ClusterPlan
	changed      map[string][]requestPart
	pending      []Scope
	pendingParts []requestPart
	publication  *verifiedPublication
}

// Collect exactly the locally observed inputs for independently settled
// end-to-end requests. CombinePlansContext designs and replays their union on
// each original device, retaining ingress, zones, routing and NAT handoffs.
func scopePlans(ctx context.Context, inv *inventory.Inventory, parts []requestPart, designed bool) (planCoverage, error) {
	for {
		if err := ctx.Err(); err != nil {
			return planCoverage{}, err
		}
		if query.WorkExhausted(ctx) {
			return planCoverage{}, nil
		}
		if designed {
			excludeSharedArrivals(inv, parts)
		}
		d, selected := collectScopes(parts)
		if !designed || len(selected) == 0 {
			return d, nil
		}
		plans, err := inv.CombinePlansContext(ctx, selected)
		if err != nil {
			return d, err
		}
		if !rejectMerged(inv, parts, plans, d.pendingParts) {
			d.plans = plans
			return d, nil
		}
	}
}

func collectScopes(parts []requestPart) (planCoverage, []inventory.ClusterPlan) {
	d := planCoverage{parts: parts, changed: map[string][]requestPart{}}
	var selected []inventory.ClusterPlan
	for _, part := range parts {
		if part.issue.Code != "" {
			d.pending = append(d.pending, part.display())
			d.pendingParts = append(d.pendingParts, part)
			continue
		}
		for _, cp := range part.plans {
			if cp.Plan.Ready() {
				d.changed[cp.Cluster] = append(d.changed[cp.Cluster], part)
			}
		}
		// Preserve no-change proofs for the effective batch baseline as well.
		selected = append(selected, part.plans...)
	}
	return d, selected
}

func rejectMerged(inv *inventory.Inventory, parts []requestPart, plans []inventory.ClusterPlan, pending []requestPart) bool {
	var blocked []inventory.Trace
	for _, p := range pending {
		blocked = append(blocked, p.trace)
	}
	removed := false
	for _, cp := range plans {
		if VerifiedMemberPlan(cp.Plan) && !touchesPending(inv, []inventory.ClusterPlan{cp}, blocked) {
			continue
		}
		for i := range parts {
			p := &parts[i]
			if p.issue.Code == "" && slices.ContainsFunc(p.plans, func(item inventory.ClusterPlan) bool { return item.Cluster == cp.Cluster }) {
				p.issue = ReviewIssue{Code: MergedPlanCoverage, Member: cp.Firewall}
				removed = true
			}
		}
	}
	return removed
}

// Two client tuples can become indistinguishable after NAT. Withhold a
// change whose actual device rule also opens an unresolved request. Every
// newly withheld request in turn protects its other hops.
func excludeSharedArrivals(inv *inventory.Inventory, parts []requestPart) {
	var pending []inventory.Trace
	for _, part := range parts {
		if part.issue.Code != "" {
			pending = append(pending, part.trace)
		}
	}
	for len(pending) > 0 {
		var next []inventory.Trace
		for i := range parts {
			part := &parts[i]
			if part.issue.Code == "" && touchesPending(inv, part.plans, pending) {
				part.issue = ReviewIssue{Code: SharedArrival}
				next = append(next, part.trace)
			}
		}
		pending = next
	}
}

func touchesPending(inv *inventory.Inventory, plans []inventory.ClusterPlan, pending []inventory.Trace) bool {
	if len(pending) == 0 {
		return false
	}
	for _, cp := range plans {
		if !cp.Plan.Ready() {
			continue
		}
		rules := PlannedRules(inv.Firewall(cp.Cluster), cp.Plan)
		for _, tr := range pending {
			for _, c := range tr.Crossings {
				if c.Cluster == cp.Cluster && opensCrossing(rules, c) {
					return true
				}
			}
		}
	}
	return false
}

func opensCrossing(rules []PlannedRule, c inventory.Crossing) bool {
	// No complete local selector exists that could prove disjointness.
	if len(rules) == 0 || c.Incomplete || c.ForwardingIssue != "" || c.CoverageGap != nil {
		return true
	}
	// When routing and inventory disagree there may be no evaluated policy
	// path. Its observed device input can still alias an independently traced
	// client. Neither zone can certify that the proposed rule is disjoint.
	opens := func(s traffic.Space) bool {
		return slices.ContainsFunc(rules, func(r PlannedRule) bool { return r.OpensTraffic(traffic.NewRegion(s)) })
	}
	for _, g := range c.ZoneConflicts {
		if opens(g.Space) {
			return true
		}
	}
	for _, g := range c.ZoneGaps {
		if opens(g.Traffic) {
			return true
		}
	}
	for _, p := range c.Paths {
		if slices.ContainsFunc(rules, func(r PlannedRule) bool { return r.OpensPath(p) }) {
			return true
		}
	}
	return false
}

func allUsable(plans []inventory.ClusterPlan) bool {
	return !slices.ContainsFunc(plans, func(cp inventory.ClusterPlan) bool { return !VerifiedMemberPlan(cp.Plan) })
}

// Keep planner diagnostics such as a missing publication address visible.
// A diagnostic plan carries no executable changes or successful proof.
func withPlanDiagnostics(plans, proposed []inventory.ClusterPlan) []inventory.ClusterPlan {
	out := slices.Clone(plans)
	for _, cp := range proposed {
		if cp.Plan == nil || VerifiedMemberPlan(cp.Plan) || slices.ContainsFunc(out, func(p inventory.ClusterPlan) bool { return p.Cluster == cp.Cluster }) {
			continue
		}
		p := *cp.Plan
		p.Changes = nil
		p.Verified = false
		cp.Plan = &p
		out = append(out, cp)
	}
	return out
}

func (coverage *planCoverage) apply(assessment *Assessment) {
	assessment.PendingScopes = coverage.pending
	assessment.pending = pendingOf(coverage.pendingParts)
	for _, part := range coverage.pendingParts {
		if part.currentUnknown {
			MarkPendingFlows(assessment, part.display().Domain, part.space)
			assessment.Verdict = query.VerdictIndeterminate
		}
	}
	coverage.recordChanges(assessment)
	if len(coverage.pending) != 0 {
		assessment.NeedsReview = true
		assessment.Disposition = ReviewRequired
		if assessment.ReviewReason.Code == "" {
			assessment.ReviewReason = coverage.pending[0].ReviewIssue
		}
	}
}

func (coverage *planCoverage) recordChanges(assessment *Assessment) {
	for i := range assessment.Firewalls {
		member := &assessment.Firewalls[i]
		if member.Plan.Ready() {
			for _, part := range coverage.changed[member.Cluster] {
				scope := part.display()
				member.ChangeScopes = append(member.ChangeScopes, scope)
				if member.origin == nil {
					member.origin = &scopeOrigin{cluster: member.Cluster, host: Device(*member).Host, plan: member.Plan, expected: member.Plan.ExpectedFingerprint(), baseline: member.Plan.Baseline}
				}
				member.origin.scopes = append(member.origin.scopes, copyScope(scope))
			}
		}
	}
}

// A complete existing proof can describe even a very wide request directly.
// Partial tickets alone need independent proofs for the remaining slices.
func completeCoverage(inv *inventory.Inventory, req query.Request, tr inventory.Trace, plans []inventory.ClusterPlan, designed bool) (planCoverage, bool) {
	d := planCoverage{plans: plans, changed: map[string][]requestPart{}}
	if req.Src.Overlaps(req.Dst) || scopeIssue(tr, plans, designed).Code != "" || !allUsable(plans) {
		return d, false
	}
	if req.Src.Overlaps(traffic.AnyIPv4()) && req.Dst.Overlaps(traffic.AnyIPv6()) || req.Src.Overlaps(traffic.AnyIPv6()) && req.Dst.Overlaps(traffic.AnyIPv4()) {
		return d, false
	}
	rules := map[string][]PlannedRule{}
	for _, cp := range plans {
		if cp.Plan.Ready() {
			rules[cp.Cluster] = PlannedRules(inv.Firewall(cp.Cluster), cp.Plan)
		}
	}
	for _, r := range applicationRequests(req) {
		for _, target := range scopeTargets(r, tr) {
			if !d.recordCoverage(r, tr, target, rules) {
				return d, false
			}
		}
	}
	for _, cp := range plans {
		if cp.Plan.Ready() && len(d.changed[cp.Cluster]) == 0 {
			return d, false
		}
	}
	return d, true
}

func scopeTargets(req query.Request, tr inventory.Trace) []inventory.DomainTarget {
	targets := slices.Clone(tr.Domains)
	if !req.Dst.IsEmpty() {
		targets = append(targets, inventory.DomainTarget{Addresses: req.Dst})
	}
	return targets
}

func (coverage *planCoverage) recordCoverage(req query.Request, tr inventory.Trace, target inventory.DomainTarget, rules map[string][]PlannedRule) bool {
	dst := target.Addresses
	if dst.IsEmpty() {
		dst = traffic.AnyAddress()
	}
	req.DstDomains = nil
	if target.Name != "" {
		req.DstDomains = []string{target.Name}
	}
	part := requestPart{request: req, space: traffic.Space{Src: req.Src, Dst: dst, Service: req.Service}}
	var app string
	if len(req.Applications) == 1 {
		app = req.Applications[0]
	}
	missing, changed := ClientCoverage(tr, part.space, target.Name, app, rules)
	for cluster, region := range changed {
		for _, s := range region.Spaces() {
			part.space = s
			coverage.changed[cluster] = append(coverage.changed[cluster], part)
		}
	}
	return missing.IsEmpty()
}

func assessCoverage(ctx context.Context, inv *inventory.Inventory, req query.Request, tr inventory.Trace, in intake.Request, intent design.Intent, plans []inventory.ClusterPlan, designed bool) (planCoverage, error) {
	if query.WorkExhausted(ctx) || slices.ContainsFunc(tr.CoverageGaps, func(g inventory.CoverageGap) bool { return g.Reason == inventory.EvaluationLimit }) {
		return limitedCoverage(req, tr), nil
	}
	if intent.NAT != nil {
		return publicationCoverage(ctx, inv, tr, req, intent, plans)
	}
	if complete, ok := completeCoverage(inv, req, tr, plans, designed); ok {
		return complete, nil
	}
	parts, err := verifySlices(ctx, inv, req, tr, in, intent, plans, designed)
	if err != nil {
		return planCoverage{}, err
	}
	return scopePlans(ctx, inv, parts, designed)
}

func limitedCoverage(req query.Request, tr inventory.Trace) planCoverage {
	var d planCoverage
	for _, target := range scopeTargets(req, tr) {
		part := resolutionTarget(req, target)
		part.issue, part.currentUnknown = ReviewIssue{Code: ScopeLimit}, true
		d.pendingParts = append(d.pendingParts, part)
		d.pending = append(d.pending, part.display())
	}
	return d
}

func applicationRequests(req query.Request) []query.Request {
	if len(req.Applications) < 2 {
		return []query.Request{req}
	}
	out := make([]query.Request, 0, len(req.Applications))
	for _, app := range req.Applications {
		r := req
		r.Applications = []string{app}
		out = append(out, r)
	}
	return out
}

// scopeOrigin keeps the analyzer's client coordinates separate from the public
// report. NAT and groups can make them differ from the device-local steps.
type scopeOrigin struct {
	cluster, host, baseline, expected string
	plan                              *design.Plan
	scopes                            []Scope
}

func copyScope(s Scope) Scope {
	s.Applications = slices.Clone(s.Applications)
	s.Users = slices.Clone(s.Users)
	s.URLCategories = slices.Clone(s.URLCategories)
	return s
}

// VerifiedScopes returns only the client ranges established by the analyzer
// for this exact member plan. Edited display labels are never approval inputs.
func (f ClusterAssessment) VerifiedScopes() []Scope {
	p := f.origin
	if p == nil || !f.Plan.Ready() || p.plan != f.Plan || p.cluster != f.Cluster || p.host != Device(f).Host ||
		p.baseline != f.Plan.Baseline || p.expected != f.Plan.ExpectedFingerprint() {
		return nil
	}
	out := make([]Scope, len(p.scopes))
	for i, s := range p.scopes {
		out[i] = copyScope(s)
	}
	return out
}
