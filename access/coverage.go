package access

import (
	"cmp"
	"context"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// Search partitions only at observed policy and forwarding boundaries.
// This caps independent proofs on a wide request without enumerating its IP pairs.
const maxScopeProofs = 128

type requestPart struct {
	request             query.Request
	space               traffic.Space
	issue               ReviewIssue
	currentUnknown      bool
	excludeSameEndpoint bool
	trace               inventory.Trace
	plans               []inventory.ClusterPlan
}

func (s requestPart) display() Scope {
	r := s.request
	scope := Scope{Src: s.space.Src.String(), Dst: s.space.Dst.String(), Service: s.space.Service.String(), ReviewIssue: s.issue,
		FromZone: r.FromZone, ToZone: r.ToZone, VirtualRouter: r.VirtualRouter, IngressInterface: r.IngressInterface, ExcludeSameEndpoint: s.excludeSameEndpoint, Users: r.Users, URLCategories: r.URLCategories, Applications: r.Applications}
	if len(r.DstDomains) == 1 {
		scope.Domain = r.DstDomains[0]
		if r.DomainAddresses(scope.Domain).IsEmpty() {
			scope.Dst = scope.Domain
		}
	}
	return scope
}

func requestSlices(req query.Request, tr inventory.Trace, in intake.Request) []requestPart {
	self := sameHosts(in, req.Service)
	var out []requestPart
	if !req.Dst.IsEmpty() {
		out = append(out, targetSlices(req, tr, "", req.Dst, self)...)
	}
	for _, d := range tr.Domains {
		dst := d.Addresses
		if dst.IsEmpty() {
			dst = traffic.AnyAddress()
		}
		out = append(out, targetSlices(req, tr, d.Name, dst, nil)...)
	}
	// Preserve the operator's source-major order when assigning new rule IDs.
	index := func(items []traffic.AddressSet, addresses traffic.AddressSet) int {
		return slices.IndexFunc(items, addresses.Overlaps)
	}
	slices.SortStableFunc(out, func(a, b requestPart) int {
		return cmp.Or(cmp.Compare(index(in.SrcItems, a.space.Src), index(in.SrcItems, b.space.Src)), cmp.Compare(index(in.DstItems, a.space.Dst), index(in.DstItems, b.space.Dst)))
	})
	return out
}

func sameHosts(in intake.Request, svc traffic.ServiceSet) []traffic.Space {
	sources := map[netip.Addr]bool{}
	for _, s := range in.SrcItems {
		if ip, ok := s.Single(); ok {
			sources[ip] = true
		}
	}
	var out []traffic.Space
	for _, d := range in.DstItems {
		if ip, ok := d.Single(); ok && sources[ip] {
			out = append(out, traffic.Space{Src: d, Dst: d, Service: svc})
		}
	}
	return out
}

func targetSlices(req query.Request, tr inventory.Trace, domain string, dst traffic.AddressSet, diagonal []traffic.Space) []requestPart {
	original := traffic.Space{Src: req.Src, Dst: dst, Service: req.Service}
	pieces := []traffic.Space{original}
	if domain == "" {
		for _, family := range []traffic.AddressSet{traffic.AnyIPv4(), traffic.AnyIPv6()} {
			pieces = partitionScopes(pieces, traffic.Space{Src: family, Dst: original.Dst, Service: req.Service})
			pieces = partitionScopes(pieces, traffic.Space{Src: original.Src, Dst: family, Service: req.Service})
		}
	}
	for boundary := range ClientScopeCuts(tr, original, domain) {
		if len(pieces) > maxScopeProofs {
			break
		}
		// A DNS-backed rule authorizes the name as a whole; known answers
		// cannot be converted to new IP permits.
		if domain != "" {
			boundary.Dst = original.Dst
		}
		if len(req.Applications) > 0 && req.Service.IsAny() {
			boundary.Service = original.Service
		}
		pieces = partitionScopes(pieces, boundary)
	}
	parts := make([]requestPart, 0, len(pieces))
	for _, piece := range pieces {
		parts = append(parts, removeSameHosts(req, domain, piece, diagonal)...)
	}
	return parts
}

func partitionScopes(pieces []traffic.Space, boundary traffic.Space) []traffic.Space {
	var next []traffic.Space
	for _, piece := range pieces {
		inside, rest := piece.Partition(boundary, next)
		next = rest
		if !inside.IsEmpty() {
			next = append(next, inside)
		}
	}
	return next
}

func removeSameHosts(req query.Request, domain string, piece traffic.Space, diagonal []traffic.Space) []requestPart {
	left := traffic.NewRegion(piece)
	var issue ReviewIssue
	for _, self := range diagonal {
		left = left.Subtract(self)
		if left.Len() > maxScopeProofs {
			issue = ReviewIssue{Code: ScopeLimit}
			break
		}
	}
	var out []requestPart
	for _, s := range left.Spaces() {
		r := req
		r.Src, r.Dst, r.Service, r.DstDomains = s.Src, s.Dst, s.Service, nil
		if domain != "" {
			r = r.ForDestinationDomain(domain, s.Dst)
		}
		out = append(out, requestPart{request: r, space: s, issue: issue, excludeSameEndpoint: issue.Code == ScopeLimit})
	}
	return out
}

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
			if why := (Firewall{Plan: p}).ReviewIssue(true); why.Code != "" {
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
	plans        []inventory.ClusterPlan
	changed      map[string][]requestPart
	pending      []Scope
	pendingParts []requestPart
	publication  *verifiedPublication
}

// Collect exactly the locally observed inputs for independently settled
// end-to-end requests. PlanTraceContext designs and replays their union on
// each original device, retaining ingress, zones, routing and NAT handoffs.
func scopePlans(ctx context.Context, inv *inventory.Inventory, parts []requestPart, intent design.Intent, designed bool) (planCoverage, error) {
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
		if !designed || len(selected.Crossings) == 0 {
			return d, nil
		}
		plans, err := inv.PlanTraceContext(ctx, selected, intent)
		if err != nil {
			return d, err
		}
		if !rejectMerged(inv, parts, plans, d.pendingParts) {
			d.plans = plans
			return d, nil
		}
	}
}

func collectScopes(parts []requestPart) (planCoverage, inventory.Trace) {
	d := planCoverage{changed: map[string][]requestPart{}}
	var selected inventory.Trace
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
		if len(part.plans) == 0 {
			continue
		}
		for _, c := range part.trace.Crossings {
			// The locator omits an unchanged service on a part. Its default
			// here is the narrowed request, not the original ticket.
			c.Crossed = slices.Clone(c.Crossed)
			for j := range c.Crossed {
				if c.Crossed[j].Service.IsEmpty() {
					c.Crossed[j].Service = part.request.Service
				}
				c.Crossed[j].Applications = part.request.Applications
			}
			i := slices.IndexFunc(selected.Crossings, func(v inventory.Crossing) bool { return v.Cluster == c.Cluster })
			if i < 0 {
				selected.Crossings = append(selected.Crossings, c)
			} else {
				selected.Crossings[i].Crossed = append(slices.Clip(selected.Crossings[i].Crossed), c.Crossed...)
			}
		}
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
	for _, part := range coverage.pendingParts {
		if part.currentUnknown {
			MarkPendingFlows(assessment, part.display().Domain, part.space)
			assessment.Verdict = query.VerdictIndeterminate
		}
	}
	for i := range assessment.Firewalls {
		member := &assessment.Firewalls[i]
		if member.Plan.Ready() {
			for _, part := range coverage.changed[member.Cluster] {
				member.ChangeScopes = append(member.ChangeScopes, part.display())
			}
		}
	}
	if len(coverage.pending) != 0 {
		assessment.NeedsReview = true
		assessment.Disposition = ReviewRequired
		if assessment.ReviewReason.Code == "" {
			assessment.ReviewReason = coverage.pending[0].ReviewIssue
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
	return scopePlans(ctx, inv, parts, intent, designed)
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
