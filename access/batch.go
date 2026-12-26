package access

import (
	"context"
	"slices"
	"strings"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// A batch retains only the local policy selectors, not all intermediate
// inventories, rule decisions or planned changes of every pending slice.
type pendingTraffic struct {
	byCluster map[string][]localArrival
	unbounded bool
}

type localArrival struct {
	from, to, application string
	policy                traffic.Space
}

func pendingOf(parts []requestPart) *pendingTraffic {
	if len(parts) == 0 {
		return nil
	}
	p := new(pendingTraffic)
	for _, part := range parts {
		if part.issue.Code == ScopeLimit {
			p.unbounded = true
			break
		}
		p.add(part.trace)
	}
	return p
}

func (p *pendingTraffic) add(tr inventory.Trace) {
	if p.byCluster == nil {
		p.byCluster = make(map[string][]localArrival)
	}
	for _, c := range tr.Crossings {
		arrivals := p.byCluster[c.Cluster]
		if c.Incomplete || c.ForwardingIssue != "" || c.CoverageGap != nil {
			arrivals = append(arrivals, localArrival{})
		}
		for _, g := range c.ZoneConflicts {
			arrivals = append(arrivals, localArrival{policy: g.Space})
		}
		for _, g := range c.ZoneGaps {
			arrivals = append(arrivals, localArrival{policy: g.Traffic})
		}
		for _, path := range c.Paths {
			local := localArrival{from: path.From, to: path.To, policy: path.Policy}
			if !path.AppInferred {
				local.application = path.Application
				if len(path.AppFamily) == 1 {
					local.application = path.AppFamily[0]
				}
			}
			arrivals = append(arrivals, local)
		}
		p.byCluster[c.Cluster] = arrivals
	}
}

func (p *pendingTraffic) include(a *Assessment) {
	if a == nil || len(a.CoverageGaps)+len(a.MissingConfigurations) > 0 {
		p.unbounded = true
		return
	}
	if !a.NeedsReview && len(a.PendingScopes) == 0 {
		return
	}
	if a.pending == nil || a.pending.unbounded {
		p.unbounded = true
		return
	}
	if p.byCluster == nil {
		p.byCluster = make(map[string][]localArrival)
	}
	for cluster, arrivals := range a.pending.byCluster {
		p.byCluster[cluster] = append(p.byCluster[cluster], arrivals...)
	}
}

// ReviewBatchContext checks the actual device changes against outstanding
// traffic in every row, including other rows' arrivals after NAT. Input must
// be the live analyzer reports, before merging scripts. A nonzero issue marks
// a row to withdraw. Replay dependent rows on the remaining approved changes
// and check again before export. This check cannot authorize a plan.
func ReviewBatchContext(ctx context.Context, rows []*Assessment) ([]ReviewIssue, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var pending pendingTraffic
	for _, a := range rows {
		pending.include(a)
	}
	issues := make([]ReviewIssue, len(rows))
	for len(pending.byCluster) > 0 || pending.unbounded {
		var next pendingTraffic
		for i, a := range rows {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if a == nil || issues[i].Code != "" {
				continue
			}
			issue := pending.review(query.WithWorkBudget(ctx, 0), a)
			if issue.Code != "" {
				issues[i] = issue
				next.add(a.Trace)
			}
		}
		pending = next
	}
	return issues, ctx.Err()
}

func (p *pendingTraffic) review(ctx context.Context, a *Assessment) ReviewIssue {
	for i := range a.Firewalls {
		f := &a.Firewalls[i]
		if !f.Plan.Ready() {
			continue
		}
		code := p.conflict(ctx, f)
		if code != "" {
			return ReviewIssue{Code: code, Member: Device(*f).Name, ClusterID: f.ClusterID}
		}
	}
	return ReviewIssue{}
}

func (p *pendingTraffic) conflict(ctx context.Context, f *ClusterAssessment) IssueCode {
	if p.unbounded {
		return IncompleteEvidence
	}
	arrivals, ok := p.byCluster[f.Cluster]
	if !ok {
		return ""
	}
	// A new translation can move another row onto an unseen policy path.
	// Its previous ACL coordinates alone cannot prove disjointness.
	if slices.ContainsFunc(f.Plan.Changes, changesNAT) {
		return UncertainNAT
	}
	if len(f.Planned) == 0 {
		return IncompleteEvidence
	}
	for _, rule := range f.Planned {
		if len(rule.opens) == 0 {
			return IncompleteEvidence
		}
		for _, arrival := range arrivals {
			if ctx.Err() != nil || !query.TakeWork(ctx, len(rule.opens)) {
				return ScopeLimit
			}
			if arrival.touchedBy(rule) {
				return SharedArrival
			}
		}
	}
	return ""
}

func changesNAT(c design.Change) bool {
	switch c.(type) {
	case design.AddNAT, design.AddStaticNAT:
		return true
	}
	return false
}

func (a localArrival) touchedBy(rule PlannedRule) bool {
	if a.policy.IsEmpty() {
		return true
	}
	if a.from != "" && a.to != "" && !rule.matchesZones(a.from, a.to) {
		return false
	}
	// Only distinct explicit applications establish separation. Inference
	// and unexpanded groups cannot narrow the packet-level exclusion.
	if a.application != "" && len(rule.Rule.Applications) > 0 &&
		len(rule.Rule.Applications) == len(rule.Rule.ApplicationObjects) &&
		!slices.ContainsFunc(rule.Rule.ApplicationObjects, func(o Object) bool {
			return o.Group || o.Missing || strings.EqualFold(o.Name, a.application)
		}) {
		return false
	}
	return slices.ContainsFunc(rule.opens, a.policy.Overlaps)
}

// Withheld removes all delivery material for a withdrawn batch row.
// Preserve current-policy observations and the reasons already outstanding.
func (r Assessment) Withheld(issue ReviewIssue) Assessment {
	r.Firewalls = slices.Clone(r.Firewalls)
	r.Resolutions = slices.Clone(r.Resolutions)
	r.PendingScopes = slices.Clone(r.PendingScopes)
	a := &r
	if issue.Code == "" {
		issue.Code = MergedPlanCoverage
	}
	pending := new(pendingTraffic)
	pending.include(a)
	pending.add(a.Trace)
	a.pending = pending
	a.NeedsReview, a.Disposition = true, ReviewRequired
	if a.ReviewReason.Code == "" {
		a.ReviewReason = issue
	}
	for i := range a.Firewalls {
		f := &a.Firewalls[i]
		f.Plan, f.Planned, f.Risks, f.ChangeScopes = nil, nil, nil, nil
		f.Candidate, f.Scripts, f.Artifact, f.ScriptTicketLines = nil, nil, "", nil
	}
	a.Devices = deviceViews(*a)
	for i, r := range a.Resolutions {
		if r.Strategy == ReviewNeeded {
			continue
		}
		r.ReviewIssue = issue
		a.PendingScopes = append(a.PendingScopes, r.Scope)
		a.Resolutions[i] = Resolution{Scope: r.Scope, Strategy: ReviewNeeded, ApplicationMember: r.ApplicationMember}
	}
	return r
}
