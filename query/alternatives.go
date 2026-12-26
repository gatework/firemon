package query

import (
	"context"

	"github.com/gatework/firemon/traffic"
)

// A partial verdict needs different original packets. Mutually exclusive
// exits for the same packet provide no evidence of which action it sees.
type alternative struct {
	path     *Path // nil for a drop before security policy
	space    traffic.Space
	symbolic bool
}

type targetOutcomes struct {
	permits, denies []alternative
}

func (t *targetOutcomes) add(p *Path, s traffic.Space, symbolic, permit bool) {
	if symbolic {
		// Different possible answers to an unresolved name are one logical
		// target. A concrete answer, in contrast, can contain many packets.
		s.Dst = traffic.AnyAddress()
	}
	a := alternative{path: p, space: s, symbolic: symbolic}
	if permit {
		t.permits = append(t.permits, a)
	} else {
		t.denies = append(t.denies, a)
	}
}

func (e *search) reconcile(ctx context.Context, paths []Path) {
	if len(paths) == 0 || len(paths) == 1 && len(e.lost) == 0 && paths[0].DestinationNAT == nil {
		return
	}
	type key struct{ domain, app, member string }
	byTarget := make(map[key]*targetOutcomes)
	var order []*targetOutcomes
	get := func(k key) *targetOutcomes {
		if byTarget[k] == nil {
			byTarget[k] = new(targetOutcomes)
			order = append(order, byTarget[k])
		}
		return byTarget[k]
	}
	for _, d := range e.lost {
		get(key{d.Domain, d.Application, d.ApplicationMember}).add(nil, d.Original, d.Domain != "" && !d.DomainResolved, false)
	}
	for i := range paths {
		p := &paths[i]
		member := ""
		if !p.AppInferred && p.Application != "" {
			member = p.matchApps()[0]
		}
		t := get(key{p.Domain, p.Application, member})
		for _, d := range p.Decisions {
			if d.Outcome == OutcomeUnknown {
				continue
			}
			for _, s := range d.Space.Spaces() {
				t.add(p, p.OriginalPart(s), p.Domain != "" && !p.DomainResolved, d.Outcome == OutcomePermit)
			}
		}
	}
	conflicts := make(map[*Path]traffic.Region)
	for _, t := range order {
		if !t.compare(ctx, conflicts) {
			return
		}
	}
	for i := range paths {
		if region, ok := conflicts[&paths[i]]; ok {
			paths[i].markConflicts(ctx, region)
		}
	}
}

func (t *targetOutcomes) compare(ctx context.Context, conflicts map[*Path]traffic.Region) bool {
	for _, a := range t.permits {
		if ctx.Err() != nil || !TakeWork(ctx, len(t.denies)) {
			return false
		}
		for _, b := range t.denies {
			if !a.space.Overlaps(b.space) {
				continue
			}
			both := a.space.Intersect(b.space)
			a.mark(conflicts, both)
			b.mark(conflicts, both)
		}
	}
	return true
}

func (a alternative) mark(conflicts map[*Path]traffic.Region, both traffic.Space) {
	if a.path == nil {
		return
	}
	if a.symbolic {
		both.Dst = a.path.Original.Dst
	}
	conflicts[a.path] = conflicts[a.path].Add(a.path.PolicyPart(both))
}

// markConflicts keeps each branch's rule and fallback action for inspection.
// Disjoint packets decided by the same rule retain their original outcome.
func (p *Path) markConflicts(ctx context.Context, conflicts traffic.Region) {
	var decisions []Decision
	for _, d := range p.Decisions {
		if !TakeWork(ctx, d.Space.Len()*conflicts.Len()) {
			p.Incomplete = true
			p.Verdict = VerdictIndeterminate
			return
		}
		rest := d.Space.SubtractRegion(conflicts)
		if !rest.IsEmpty() {
			certain := d
			certain.Space = rest
			decisions = append(decisions, certain)
		}
		var overlaps []traffic.Space
		for _, s := range conflicts.Spaces() {
			overlaps = append(overlaps, d.Space.Intersect(s).Spaces()...)
		}
		if hit := traffic.DisjointRegion(overlaps...); !hit.IsEmpty() {
			d.Space, d.Outcome, d.PathConflict = hit, OutcomeUnknown, true
			decisions = append(decisions, d)
		}
	}
	p.Decisions = decisions
	p.Verdict = VerdictIndeterminate
}
