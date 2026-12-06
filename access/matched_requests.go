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

func attachMatchedRequests(firewalls []Firewall, t inventory.Trace, flows []Flow) {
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
		arrivals := arrivalsFor(t, f.space, f.Domain)
		for _, c := range t.Crossings {
			if !c.Incomplete && len(index[c.Cluster]) > 0 {
				recordRequestMatches(index[c.Cluster], c, arrivals[c.Cluster], f)
			}
		}
	}
}

func recordRequestMatches(rules map[string]*matchedRule, c inventory.Crossing, arrivals []arrival, f Flow) {
	for _, p := range c.Paths {
		if p.Domain != f.Domain || p.Incomplete || len(p.NATUncertain)+len(p.Conditions) > 0 {
			continue
		}
		target := matchTarget{domain: f.Domain, resolved: p.DomainResolved}
		if !p.AppInferred {
			target.app = p.Application
		}
		for _, d := range p.Decisions {
			if d.Rule == nil || len(d.Possible)+len(d.Assumed) > 0 || d.Outcome != query.OutcomePermit && d.Outcome != query.OutcomeDeny {
				continue
			}
			if r := rules[d.Rule.ID()]; r != nil {
				r.record(target, &p, d.Space, arrivals, f.space)
			}
		}
	}
}

func (r *matchedRule) record(target matchTarget, path *query.Path, decided traffic.Region, arrivals []arrival, request traffic.Space) {
	for _, policy := range decided.Spaces() {
		local := path.OriginalPart(policy)
		for _, a := range arrivals {
			s := a.client(local).Intersect(request)
			if s.IsEmpty() || !a.proves(s, path, decided) {
				continue
			}
			for _, family := range []traffic.AddressSet{traffic.AnyIPv4(), traffic.AnyIPv6()} {
				sameFamily := traffic.Space{Src: s.Src.Intersect(family), Dst: s.Dst.Intersect(family), Service: s.Service}
				r.add(target, sameFamily)
			}
		}
	}
}

// A pool's preimage can include clients whose other possible translation hits
// a different rule. Only attribute a client if all its possible translations
// on this arrival are covered by the observed decision.
func (a arrival) proves(client traffic.Space, path *query.Path, decided traffic.Region) bool {
	forwarded := client
	for _, step := range a.chain {
		forwarded = step.Forward(forwarded)
	}
	return !forwarded.IsEmpty() && a.space.ContainsSpace(forwarded) && path.Original.ContainsSpace(forwarded) && decided.ContainsSpace(path.PolicyPart(forwarded))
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
