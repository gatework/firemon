package converge

import (
	"cmp"
	"context"
	"fmt"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// verify compares each affected rule's possible traffic across all relevant
// time states. Merged rules must also preserve the union of their matches.
func verify(ctx context.Context, fw, after *firemon.Firewall, affected []*firemon.SecurityRule, merged []mergeCheck, at time.Time, workers int) error {
	// Also prove the full post-change bound in the kept rule's own zones.
	// The original definitions alone need not cover its new matches there.
	affected = slices.Grow(slices.Clip(affected), len(merged))
	for _, m := range merged {
		r, ok := after.Rule(m.keep)
		if !ok || !(withinRegion(traffic.NewRegion(r.Match()), m.want) && withinRegion(m.want, traffic.NewRegion(r.Match()))) {
			return fmt.Errorf("%w: merged rule %s does not match exactly what it replaces", ErrPolicyChanged, m.keep)
		}
		affected = append(affected, r)
	}
	zones := zoneNames(fw.Config())
	beforeEngine, afterEngine := query.New(fw, query.Options{}), query.New(after, query.Options{})
	timed := slices.Concat(scheduledRules(fw), scheduledRules(after))
	return parallel(ctx, affected, workers, func(r *firemon.SecurityRule) error {
		if r.Ignored() || r.ExpiredAt(at) || r.Bound().IsEmpty() {
			return nil
		}
		var relevant []*firemon.SecurityRule
		for _, s := range timed {
			if s.Bound().Overlaps(r.Bound()) && zonesMeet(s, r) {
				relevant = append(relevant, s)
			}
		}
		times, err := fw.PolicyTimes(at, "", relevant)
		if err != nil {
			return fmt.Errorf("converge: schedule proof for rule %s: %w", r.ID(), err)
		}
		for _, instant := range times {
			if err := sameDecisions(ctx, beforeEngine, afterEngine, r, zones, instant); err != nil {
				return err
			}
		}
		return nil
	})
}

// scheduledRules are the rules with a schedule or a validity window.
func scheduledRules(fw *firemon.Firewall) []*firemon.SecurityRule {
	return slices.DeleteFunc(fw.Rules(), func(r *firemon.SecurityRule) bool { return !r.Scheduled() })
}

// sameDecisions compares the decisions of rule r's traffic before and
// after on every zone pair r applies to.
func sameDecisions(ctx context.Context, before, after *query.Engine, r *firemon.SecurityRule, zones []string, at time.Time) error {
	pairs := pairsOf(r, zones)
	if len(pairs) == 0 {
		return fmt.Errorf("%w: no applicable zone pair for rule %s", ErrPolicyChanged, r.ID())
	}
	for _, pair := range pairs {
		if err := ctx.Err(); err != nil {
			return err
		}
		a := before.EvaluateApplicationContext(ctx, pair.from, pair.to, r.Bound(), "", at)
		b := after.EvaluateApplicationContext(ctx, pair.from, pair.to, r.Bound(), "", at)
		if err := ctx.Err(); err != nil {
			return err
		}
		if a.Incomplete || b.Incomplete {
			return fmt.Errorf("converge: verification of rule %s exceeded the budget", r.ID())
		}
		// Both evaluations partition the same bound. Every packet must
		// keep its disposition, logging, inspection and policy group.
		observed := treatmentRegions(b)
		for key, spaces := range treatmentRegions(a) {
			if !withinRegion(traffic.DisjointRegion(spaces...), traffic.DisjointRegion(observed[key]...)) {
				return fmt.Errorf("%w: rule %s, %s -> %s", ErrPolicyChanged, r.ID(), pair.from, pair.to)
			}
		}
	}
	return nil
}

type disposition struct {
	outcome, fallback query.Outcome
	possible          string
	treatment         treatment
}

func treatmentRegions(p query.Path) map[disposition][]traffic.Space {
	regions := make(map[disposition][]traffic.Space)
	for _, d := range p.Decisions {
		key := disposition{outcome: d.Outcome, fallback: d.FallbackOutcome}
		// Unknown is not an equivalence class. Each possible first match
		// must remain in the same order for an unobserved application or user.
		if len(d.Possible) > 0 {
			ids := make([]string, len(d.Possible))
			for i, rule := range d.Possible {
				ids[i] = rule.ID()
			}
			key.possible = fmt.Sprintf("%q", ids)
		}
		if d.Rule != nil {
			key.treatment = treatmentOf(d.Rule)
		}
		regions[key] = append(regions[key], d.Space.Spaces()...)
	}
	return regions
}

// parallel runs check for every rule on a bounded number of goroutines and
// returns the first error in rule order, so the result does not depend on
// scheduling. The engines are safe for concurrent use.
func parallel(ctx context.Context, rules []*firemon.SecurityRule, workers int, check func(*firemon.SecurityRule) error) error {
	workers = max(1, min(cmp.Or(workers, runtime.GOMAXPROCS(0)), len(rules)))
	if workers == 1 {
		for _, r := range rules {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := check(r); err != nil {
				return err
			}
		}
		return ctx.Err()
	}
	errs := make([]error, len(rules))
	work := make(chan int)
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for i := range work {
				if ctx.Err() != nil {
					return
				}
				errs[i] = check(rules[i])
			}
		})
	}
dispatch:
	for i := range rules {
		select {
		case work <- i:
		case <-ctx.Done():
			break dispatch
		}
	}
	close(work)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return err
	}
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

type zonePair struct{ from, to string }

// pairsOf lists the zone pairs a rule applies to; a rule for any zone is
// checked on the zones that have interfaces.
func pairsOf(r *firemon.SecurityRule, zones []string) []zonePair {
	from, to := r.Zones()
	if len(from) == 0 {
		from = zones
	}
	if len(to) == 0 {
		to = zones
	}
	var out []zonePair
	for _, f := range from {
		for _, t := range to {
			if r.Applies(f, t) {
				out = append(out, zonePair{f, t})
			}
		}
	}
	return out
}

// Interface bindings may name zones without a standalone declaration.
// Include those names in the proof even when the zone list is partial.
func zoneNames(cfg *firemon.Config) []string {
	var zones []string
	seen := make(map[string]bool)
	add := func(zone string) {
		if zone != "" && !seen[zone] {
			zones = append(zones, zone)
			seen[zone] = true
		}
	}
	for _, in := range cfg.Interfaces {
		if !in.Management {
			add(in.Zone)
		}
	}
	if len(zones) == 0 {
		for _, z := range cfg.Zones {
			add(z.Name)
		}
	}
	if len(zones) == 0 {
		return []string{""}
	}
	return zones
}

// withinRegion reports a ⊆ b. A change that leaves a decision alone
// usually yields the very same pieces: compare them first, subtract only
// when they differ.
func withinRegion(a, b traffic.Region) bool {
	if x, y := a.Spaces(), b.Spaces(); slices.EqualFunc(x, y, traffic.Space.Equal) {
		return true
	}
	return regionCovers(b, a)
}

// regionCovers reports whether every packet of inner is in outer, space by
// space: a space is done as soon as the outer spaces that touch it have
// taken it all.
func regionCovers(outer, inner traffic.Region) bool {
	spaces := outer.Spaces()
	for _, s := range inner.Spaces() {
		rest := traffic.NewRegion(s)
		for _, o := range spaces {
			if !o.Overlaps(s) {
				continue
			}
			if rest = rest.Subtract(o); rest.IsEmpty() {
				break
			}
		}
		if !rest.IsEmpty() {
			return false
		}
	}
	return true
}
