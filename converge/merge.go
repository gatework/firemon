package converge

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/traffic"
)

// mergeable finds groups of rules that become one by extending the first
// in the one dimension where they differ. Rules merge only when they agree
// on everything else that decides or labels traffic (zones, rule-type,
// action, applications, logging, group), and only when moving the later
// rules' traffic up to the first rule's position changes no decision: no
// rule in between with different treatment, or that cannot be evaluated, may
// match it.
func mergeable(ctx context.Context, fw *firemon.Firewall, flagged map[int]bool, at time.Time, budget int) (out []Finding, incomplete []string) {
	rules := fw.Rules()
	buckets := map[mergeClass][]*firemon.SecurityRule{}
	var keys []mergeClass
	for _, r := range rules {
		if !mergeEligible(r, flagged, at) {
			continue
		}
		k := mergeKey(r)
		if _, ok := buckets[k]; !ok {
			keys = append(keys, k)
		}
		buckets[k] = append(buckets[k], r)
	}
	for _, k := range keys {
		if ctx.Err() != nil {
			return nil, nil
		}
		f, cut := mergeBucket(ctx, rules, buckets[k], budget)
		out, incomplete = append(out, f...), append(incomplete, cut...)
	}
	return out, incomplete
}

func mergeEligible(r *firemon.SecurityRule, flagged map[int]bool, at time.Time) bool {
	spec := r.Spec()
	return !spec.HasUnrenderedAttributes() && !r.Ignored() && r.Decidable() && !r.Scheduled() && !r.ExpiredAt(at) && !flagged[r.RuleNumber()] &&
		(r.Action() == firemon.ActionPermit || r.Action() == firemon.ActionDeny) &&
		!spec.NegateSource && !spec.NegateDestination && !r.Match().IsEmpty()
}

// treatment holds the effects and labels applied to a matched packet.
type treatment struct {
	action     firemon.Action
	response   string
	handling   string
	log        firemon.Logging
	group      string
	inspection string
	tags       string
}

func treatmentOf(r *firemon.SecurityRule) treatment {
	spec := r.Spec()
	t := treatment{
		action: spec.Action, response: spec.DenyResponse, log: spec.Log,
		group: spec.Group, inspection: sortedNames(spec.Inspection), tags: sortedNames(spec.Tags),
	}
	if len(spec.Handling) > 0 {
		// Opaque controls can have per-rule state. Retain their order.
		t.handling = fmt.Sprintf("%q", spec.Handling)
	}
	return t
}

type mergeClass struct {
	treatment    treatment
	from, to     string
	scope        firemon.ZoneScope
	applications string
	defaultPorts bool
	criteria     string
}

func mergeKey(r *firemon.SecurityRule) mergeClass {
	s := r.Spec()
	return mergeClass{treatmentOf(r), sortedNames(s.From), sortedNames(s.To), s.Scope,
		sortedNames(r.Applications()), s.DefaultPorts, sortedNames(firemon.Criteria(s.Conditions))}
}

func sortedNames(names []string) string {
	if len(names) == 0 {
		return ""
	}
	// Quote individual names so embedded commas or other separators never
	// equate a single name with several.
	return fmt.Sprintf("%q", slices.Sorted(slices.Values(names)))
}

// mergeBucket groups the rules of one bucket, each with the earliest rule
// it can join.
func mergeBucket(ctx context.Context, all, bucket []*firemon.SecurityRule, budget int) (out []Finding, incomplete []string) {
	used := map[string]bool{}
	for i, first := range bucket {
		if used[first.ID()] {
			continue
		}
		var field design.Field
		var later []string
		for _, l := range bucket[i+1:] {
			if ctx.Err() != nil {
				return nil, nil
			}
			if used[l.ID()] {
				continue
			}
			d, ok := differing(first.Match(), l.Match())
			if !ok || (field != design.FieldUnset && d != field) {
				continue
			}
			safe, complete := orderSafe(all, first, l, budget)
			if !complete {
				incomplete = append(incomplete, l.ID())
			}
			if !safe {
				continue
			}
			field = d
			later = append(later, l.ID())
			used[l.ID()] = true
		}
		if len(later) == 0 {
			continue
		}
		out = append(out, Finding{
			ID: CategoryMergeable.String() + ":" + first.ID(), Category: CategoryMergeable, Tier: TierSafe, Evidence: EvidenceStatic,
			Rules: append([]string{first.ID()}, later...), Merge: &Merge{Keep: first.ID(), Remove: later, Field: field},
		})
	}
	return out, incomplete
}

// differing returns the one dimension in which two matches differ; false
// when they differ in none (a redundant rule, reported as such) or in more.
func differing(a, b traffic.Space) (design.Field, bool) {
	src, dst, svc := a.Src.Equal(b.Src), a.Dst.Equal(b.Dst), a.Service.Equal(b.Service)
	switch {
	case !src && dst && svc:
		return design.FieldSource, true
	case src && !dst && svc:
		return design.FieldDestination, true
	case src && dst && !svc:
		return design.FieldService, true
	default:
		return design.FieldUnset, false
	}
}

// orderSafe reports whether the traffic of later can be decided at the
// position of first: every rule in between that may match it decides it
// the same way.
// It stops, unsafe and incomplete, after budget rules in between.
func orderSafe(all []*firemon.SecurityRule, first, later *firemon.SecurityRule, budget int) (safe, complete bool) {
	between := all[first.RuleNumber() : later.RuleNumber()-1]
	if len(between) > budget {
		return false, false
	}
	moved := traffic.NewRegion(later.Match()).Subtract(first.Match())
	want := treatmentOf(later)
	for _, x := range between {
		if x.Ignored() || !zonesMeet(x, later) || !moved.Overlaps(x.Bound()) {
			continue
		}
		if treatmentOf(x) != want || !x.Decidable() || x.Scheduled() {
			return false, true
		}
	}
	return true, true
}

// zonesMeet reports whether two rules can apply to a common zone pair.
func zonesMeet(a, b *firemon.SecurityRule) bool {
	af, at := a.Zones()
	bf, bt := b.Zones()
	meet := func(x, y []string) bool {
		return len(x) == 0 || len(y) == 0 || slices.ContainsFunc(x, func(z string) bool { return slices.Contains(y, z) })
	}
	return meet(af, bf) && meet(at, bt)
}
