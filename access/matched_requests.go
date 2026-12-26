package access

import (
	"slices"

	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// Keep each observed rule and named target independent. The region deduplicates
// overlapping input items and repeated decisions without joining their axes.
type matchedRule struct {
	detail *RuleDetail
	seen   map[matchTarget]traffic.Region
}

type matchTarget struct {
	domain, app string
	resolved    bool
}

func attachMatchedRequests(firewalls []ClusterAssessment, t inventory.Trace, flows []Flow) {
	index := make(map[string]map[string]*matchedRule, len(firewalls))
	for i := range firewalls {
		fw := &firewalls[i]
		fw.Rules = slices.Clone(fw.Rules)
		rules := make(map[string]*matchedRule, len(fw.Rules))
		for j := range fw.Rules {
			detail := &fw.Rules[j]
			detail.MatchedRequests = nil
			rules[detail.RuleID] = &matchedRule{detail: detail, seen: map[matchTarget]traffic.Region{}}
		}
		index[fw.Cluster] = rules
	}
	// Flows is the full bounded summary. Discrete input pairs remain their own
	// rows; wide queries intersect disjoint decision regions with grouped inputs.
	for _, f := range flows {
		if f.InputIssue != "" || len(f.Hops) == 0 {
			continue
		}
		arrivals := t.ArrivalsFor(f.space, f.Domain)
		for _, c := range t.Crossings {
			if !c.Incomplete && len(index[c.Cluster]) > 0 {
				recordRequestMatches(index[c.Cluster], c, arrivals[c.Cluster], f)
			}
		}
	}
}

// Match evidence requires an established path and first match. A port-based
// application assumption can settle a verdict without proving the rule hit.
func establishedPath(p *query.Path) bool {
	return !p.Incomplete && len(p.NATUncertain)+len(p.Conditions) == 0 && !(p.AppInferred && p.AppDecisive)
}

func establishedDecision(d query.Decision) bool {
	return d.Rule != nil && !d.PathConflict && len(d.Possible)+len(d.Assumed) == 0 && (d.Outcome == query.OutcomePermit || d.Outcome == query.OutcomeDeny)
}

func recordRequestMatches(rules map[string]*matchedRule, c inventory.Crossing, arrivals []inventory.Arrival, f Flow) {
	for _, p := range c.Paths {
		if p.Domain != f.Domain || !establishedPath(&p) {
			continue
		}
		target := matchTarget{domain: f.Domain, resolved: p.DomainResolved}
		if !p.AppInferred {
			target.app = p.Application
			if len(p.AppFamily) == 1 {
				// An explicit group can reach different rules for each member.
				target.app = p.AppFamily[0]
			}
		}
		for _, d := range p.Decisions {
			if !establishedDecision(d) {
				continue
			}
			if r := rules[d.Rule.ID()]; r != nil {
				r.record(target, &p, d.Space, arrivals, f.space)
			}
		}
	}
}

func (r *matchedRule) record(target matchTarget, path *query.Path, decided traffic.Region, arrivals []inventory.Arrival, request traffic.Space) {
	for _, policy := range decided.Spaces() {
		local := path.OriginalPart(policy)
		for _, a := range arrivals {
			s := a.Client(local).Intersect(request)
			if s.IsEmpty() || !a.Proves(s, path, decided) {
				continue
			}
			for _, family := range []traffic.AddressSet{traffic.AnyIPv4(), traffic.AnyIPv6()} {
				sameFamily := traffic.Space{Src: s.Src.Intersect(family), Dst: s.Dst.Intersect(family), Service: s.Service}
				r.add(target, sameFamily)
			}
		}
	}
}

func (r *matchedRule) add(target matchTarget, space traffic.Space) {
	remaining := traffic.NewRegion(space).SubtractRegion(r.seen[target])
	for _, s := range remaining.Spaces() {
		if _, single := s.Src.Single(); target.domain == "" && single && s.Src.Equal(s.Dst) {
			continue
		}
		scope := Scope{Src: s.Src.String(), Dst: s.Dst.String(), Service: s.Service.String(), Domain: target.domain,
			ExcludeSameEndpoint: target.domain == "" && s.Src.Overlaps(s.Dst)}
		if target.domain != "" && !target.resolved {
			scope.Dst = target.domain
		}
		if target.app != "" {
			scope.Applications = []string{target.app}
		}
		r.detail.MatchedRequests = append(r.detail.MatchedRequests, scope)
	}
	r.seen[target] = r.seen[target].Union(remaining)
}
