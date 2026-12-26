package access

import (
	"context"
	"slices"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// Strategy describes what is needed for one exact part of the original request.
type Strategy string

// Resolution strategies for policy, forwarding and NAT.
const (
	AlreadySatisfied Strategy = "satisfied"
	ExtendRule       Strategy = "extend_rule"
	NewRule          Strategy = "new_rule"
	ChangeNeeded     Strategy = "change_required"
	ReviewNeeded     Strategy = "review_required"
	NoFirewall       Strategy = "no_firewall"
	NATChange        Strategy = "nat_change"
)

// Resolution identifies a decision or a verified change in client coordinates.
// A part can have several entries when it requires changes on several firewalls.
type Resolution struct {
	Scope
	// ApplicationMember identifies a concrete application within the requested group.
	ApplicationMember string            `json:"application_member,omitempty"`
	Strategy          Strategy          `json:"strategy"`
	Device            *inventory.Device `json:"device,omitempty"`
	RuleID            string            `json:"rule_id,omitempty"`
	Conditional       bool              `json:"conditional,omitempty"`
}

type resolutionKey struct {
	strategy         Strategy
	member, ruleID   string
	from, to, vr, in string
	conditional      bool
}

type resolutionEvidence struct {
	key    resolutionKey
	device inventory.Device
	spaces []traffic.Space
}

type resolvedTarget struct {
	entries []resolutionEvidence
	index   map[resolutionKey]int
	actual  traffic.Region
	denied  traffic.Region
	planned traffic.Region
	pending traffic.Region
}

func (r *resolvedTarget) add(key resolutionKey, device inventory.Device, scope traffic.Region) {
	if scope.IsEmpty() {
		return
	}
	i, ok := r.index[key]
	if !ok {
		i = len(r.entries)
		r.index[key] = i
		r.entries = append(r.entries, resolutionEvidence{key: key, device: device})
	}
	r.entries[i].spaces = append(r.entries[i].spaces, scope.Spaces()...)
}

// resolutions projects located decisions and verified changes into client
// coordinates before the report selects any page for display.
func resolutions(ctx context.Context, report Assessment, req query.Request, coverage planCoverage, needsNAT bool) ([]Resolution, error) {
	if report.SameEndpoint() && !needsNAT {
		return []Resolution{{Scope: (requestPart{request: req, space: req.Space()}).display(), Strategy: NoFirewall}}, nil
	}
	var out []Resolution
	for _, scope := range report.PendingScopes {
		out = append(out, Resolution{Scope: scope, Strategy: ReviewNeeded})
	}
	tr := report.Trace
	if p := coverage.publication; p != nil {
		req, tr = p.request, p.trace
	} else if needsNAT || len(report.MissingConfigurations) > 0 || slices.ContainsFunc(report.CoverageGaps, func(g inventory.CoverageGap) bool {
		return g.Reason != inventory.IncompleteConfiguration
	}) {
		if len(out) == 0 {
			out = unresolvedRequest(report, req)
		}
		return out, ctx.Err()
	}
	for _, r := range applicationRequests(req) {
		for _, target := range scopeTargets(r, tr) {
			entries, err := resolveTarget(ctx, resolutionTarget(r, target), tr, report, coverage)
			if err != nil {
				return nil, err
			}
			out = append(out, entries...)
		}
	}
	return out, ctx.Err()
}

func unresolvedRequest(report Assessment, req query.Request) []Resolution {
	var out []Resolution
	for _, target := range scopeTargets(req, report.Trace) {
		s := resolutionTarget(req, target)
		s.issue = report.ReviewReason
		out = append(out, Resolution{Scope: s.display(), Strategy: ReviewNeeded})
	}
	return out
}

func resolutionTarget(req query.Request, target inventory.DomainTarget) requestPart {
	dst := target.Addresses
	if dst.IsEmpty() {
		dst = traffic.AnyAddress()
	}
	req.DstDomains = nil
	if target.Name != "" {
		req = req.ForDestinationDomain(target.Name, target.Addresses)
	}
	return requestPart{request: req, space: traffic.Space{Src: req.Src, Dst: dst, Service: req.Service}}
}

func (s requestPart) regionOf(scopes []requestPart) traffic.Region {
	var region traffic.Region
	for _, part := range scopes {
		if slices.Equal(part.request.DstDomains, s.request.DstDomains) && slices.Equal(part.request.Applications, s.request.Applications) {
			region = region.Add(s.space.Intersect(part.space))
		}
	}
	return region
}

func resolveTarget(ctx context.Context, part requestPart, tr inventory.Trace, report Assessment, coverage planCoverage) ([]Resolution, error) {
	domain := part.display().Domain
	// A permit for one group member and a denial for another may cover
	// identical packets. Intersect evidence across hops within a member.
	members := make(map[string]*resolvedTarget)
	var order []string
	pending := part.regionOf(coverage.pendingParts)
	resolve := func(member string) *resolvedTarget {
		if members[member] == nil {
			members[member] = &resolvedTarget{index: make(map[resolutionKey]int), pending: pending}
			order = append(order, member)
		}
		return members[member]
	}
	arrivals := tr.ArrivalsFor(part.space, domain)
	for _, crossing := range tr.Crossings {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		i := slices.IndexFunc(report.Firewalls, func(f ClusterAssessment) bool { return f.Cluster == crossing.Cluster })
		var fw ClusterAssessment
		if i >= 0 {
			fw = report.Firewalls[i]
		}
		qualified := part.regionOf(coverage.changed[crossing.Cluster])
		for i := range crossing.Paths {
			p := &crossing.Paths[i]
			if p.Domain != domain || len(part.request.Applications) == 1 && p.Application != part.request.Applications[0] {
				continue
			}
			var member string
			if !p.AppInferred && len(p.AppFamily) == 1 {
				member = p.AppFamily[0]
			}
			resolve(member).addPath(crossing, p, arrivals[crossing.Cluster], fw.Planned, qualified)
		}
		if fw.Plan.Ready() && fw.Plan.NAT != nil && fw.Plan.NAT.Status == design.NATStatusAdded {
			d := crossing.EvaluatedMember()
			resolve("").add(resolutionKey{strategy: NATChange, member: d.Name, ruleID: fw.Plan.NAT.Rule}, d, qualified)
		}
	}
	if len(order) == 0 {
		resolve("")
	}
	var out []Resolution
	for _, member := range order {
		entries := members[member].finish(part, tr.Inside, domain)
		for i := range entries {
			entries[i].ApplicationMember = member
		}
		out = append(out, entries...)
	}
	return out, ctx.Err()
}

func (r *resolvedTarget) addPath(c inventory.Crossing, p *query.Path, arrivals []inventory.Arrival, changes []PlannedRule, qualified traffic.Region) {
	device := c.EvaluatedMember()
	key := resolutionKey{member: device.Name, from: p.From, to: p.To, vr: p.VirtualRouter, in: p.Ingress}
	for _, a := range arrivals {
		if !a.MatchesPath(p) {
			continue
		}
		present := a.Client(p.Original)
		if present.IsEmpty() {
			continue
		}
		r.actual = r.actual.Add(present)
		if p.Incomplete || c.Incomplete || c.CoverageGap != nil {
			r.denied = r.denied.Add(present)
			continue
		}
		for _, d := range p.Decisions {
			r.addDecision(key, device, a, p, d)
		}
		r.addChanges(key, device, a, p, changes, qualified)
	}
}

func (r *resolvedTarget) addDecision(key resolutionKey, device inventory.Device, a inventory.Arrival, p *query.Path, d query.Decision) {
	var slots traffic.Region
	for _, s := range d.Space.Spaces() {
		slots = slots.Add(a.Client(p.OriginalPart(s)))
	}
	if d.Outcome != query.OutcomePermit {
		r.denied = r.denied.Union(slots)
	}
	switch d.Outcome {
	case query.OutcomePermit:
		key.strategy = AlreadySatisfied
	case query.OutcomeDeny, query.OutcomeDefault:
		key.strategy = ChangeNeeded
	case query.OutcomeUnknown, query.OutcomeUnset:
		key.strategy = ReviewNeeded
	}
	key.conditional = len(d.Conditional()) > 0 || p.AppInferred && p.AppDecisive
	if d.Rule != nil {
		key.ruleID = d.Rule.ID()
	}
	r.add(key, device, slots)
}

func (r *resolvedTarget) addChanges(key resolutionKey, device inventory.Device, a inventory.Arrival, p *query.Path, changes []PlannedRule, qualified traffic.Region) {
	if qualified.IsEmpty() {
		return
	}
	for _, rule := range changes {
		s := changedOn(a, traffic.Region{}, p, []PlannedRule{rule}, p.Application)
		s = intersectRegions(s, qualified).SubtractRegion(r.pending)
		key.strategy, key.ruleID = NewRule, rule.Rule.RuleID
		if rule.Kind == "modify" {
			key.strategy = ExtendRule
		}
		r.planned = r.planned.Union(s)
		r.add(key, device, s)
	}
}

func (r *resolvedTarget) finish(part requestPart, inside []inventory.Inside, domain string) []Resolution {
	var out []Resolution
	allowed := r.actual.SubtractRegion(r.denied).SubtractRegion(r.pending).SubtractRegion(r.planned)
	missing := r.denied.SubtractRegion(r.pending).SubtractRegion(r.planned)
	for _, item := range r.entries {
		s := traffic.NewRegion(item.spaces...)
		switch item.key.strategy {
		case AlreadySatisfied:
			s = intersectRegions(s, allowed)
		case ChangeNeeded, ReviewNeeded:
			s = intersectRegions(s, missing)
			if item.key.strategy == ReviewNeeded {
				note := part
				note.issue = ReviewIssue{Code: UncertainPolicy, Member: item.device.Name}
				out = appendResolutions(out, note, s, item)
				continue
			}
		case ExtendRule, NewRule, NoFirewall, NATChange:
		}
		out = appendResolutions(out, part, s, item)
	}
	for _, in := range inside {
		if in.Domain == domain {
			s := traffic.NewRegion(in.Traffic(part.space.Service).Intersect(part.space)).SubtractRegion(r.actual).SubtractRegion(r.pending)
			out = appendResolutions(out, part, s, resolutionEvidence{key: resolutionKey{strategy: NoFirewall}})
		}
	}
	return out
}

func intersectRegions(a, b traffic.Region) traffic.Region {
	var out traffic.Region
	for _, s := range a.Spaces() {
		out = out.Union(b.Intersect(s))
	}
	return out
}

func appendResolutions(out []Resolution, part requestPart, r traffic.Region, item resolutionEvidence) []Resolution {
	var device *inventory.Device
	if item.device.Name != "" {
		device = &item.device
	}
	for _, s := range r.Spaces() {
		part.space = s
		scope := part.display()
		if item.key.member != "" && item.key.strategy != NATChange {
			scope.FromZone, scope.ToZone = item.key.from, item.key.to
			scope.VirtualRouter, scope.IngressInterface = item.key.vr, item.key.in
		}
		out = append(out, Resolution{Scope: scope, Strategy: item.key.strategy, Device: device, RuleID: item.key.ruleID, Conditional: item.key.conditional})
	}
	return out
}
