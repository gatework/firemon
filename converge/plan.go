package converge

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// Errors of Plan.
var (
	// ErrNotSafe reports a selected finding that is not in the Safe tier.
	ErrNotSafe = errors.New("converge: finding needs review, not a change")
	// ErrUnknownFinding reports a selected ID the report does not hold.
	ErrUnknownFinding = errors.New("converge: unknown finding")
	// ErrPolicyChanged reports a cleanup that would change a decision.
	ErrPolicyChanged = errors.New("converge: cleanup changes the effective policy")
	// ErrStaleReport reports a report of another configuration.
	ErrStaleReport = errors.New("converge: the report is of another configuration")
	// ErrDuplicateRuleIDs reports rule changes on a configuration whose
	// rule IDs are not unique, so that an ID names no single rule.
	ErrDuplicateRuleIDs = errors.New("converge: rule IDs are not unique")
	// ErrUnknownRule reports a finding that names a rule fw lacks.
	ErrUnknownRule = errors.New("converge: unknown rule")
)

// Selection picks findings to plan; empty selects every Safe finding.
type Selection struct {
	IDs        []string
	Categories []Category
}

// PlanOptions configure Plan.
type PlanOptions struct {
	Now    func() time.Time
	Naming design.Naming
	// Workers caps concurrent rule proofs. Zero uses GOMAXPROCS.
	Workers int
}

// Plan designs the changes that resolve the selected Safe findings and
// verifies that the effective policy stays the same: every decision of
// every zone pair, for the traffic of the changed rules, is equal before
// and after. Merges extend the first rule and delete the others; rules
// that never take effect are deleted; unused objects are deleted groups
// first. Deleting rules can leave more objects unused: review again after
// applying.
func Plan(fw *firemon.Firewall, rep Report, sel Selection, opts PlanOptions) (*design.Plan, error) {
	return PlanContext(context.Background(), fw, rep, sel, opts)
}

// PlanContext plans a cleanup and stops the policy proof when ctx is canceled.
func PlanContext(ctx context.Context, fw *firemon.Firewall, rep Report, sel Selection, opts PlanOptions) (*design.Plan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if gaps := fw.EvaluationGaps(); len(gaps) > 0 {
		return nil, fmt.Errorf("%w: %s", ErrPolicyChanged, gaps[0].Reason)
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	if rep.Baseline != "" && rep.Baseline != fw.Fingerprint() {
		return nil, ErrStaleReport
	}
	chosen, err := selectFindings(rep, sel)
	if err != nil {
		return nil, err
	}
	if len(rep.DuplicateRuleIDs) > 0 && slices.ContainsFunc(chosen, func(f Finding) bool { return len(f.Rules) > 0 }) {
		return nil, fmt.Errorf("%w: %s", ErrDuplicateRuleIDs, strings.Join(rep.DuplicateRuleIDs, ","))
	}
	b := newBuilder(fw, opts.Naming)
	for _, f := range chosen {
		for _, o := range f.Objects {
			if f.Category == CategoryUnusedObject {
				b.cat.Avoid(o.Name) // never extend a rule with an object being deleted
			}
		}
	}
	for _, f := range chosen {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := b.add(f); err != nil {
			return nil, err
		}
	}
	ids := make([]string, len(chosen))
	for i, f := range chosen {
		ids[i] = f.ID
	}
	affected, merged, workers := b.affected, b.merged, opts.Workers
	return design.NewCleanupPlanContext(ctx, fw, b.changes(), now(), func(ctx context.Context, before, after *firemon.Firewall, at time.Time) error {
		return verify(ctx, before, after, affected, merged, at, workers)
	}, ids...)
}

func selectFindings(rep Report, sel Selection) ([]Finding, error) {
	var out []Finding
	if len(sel.IDs) == 0 {
		for _, f := range rep.Findings {
			if f.Tier == TierSafe && (len(sel.Categories) == 0 || slices.Contains(sel.Categories, f.Category)) {
				out = append(out, f)
			}
		}
		return out, nil
	}
	for _, id := range sel.IDs {
		f, ok := rep.Find(id)
		switch {
		case !ok:
			return nil, fmt.Errorf("%w %q", ErrUnknownFinding, id)
		case f.Tier != TierSafe:
			return nil, fmt.Errorf("%w: %s", ErrNotSafe, id)
		}
		out = append(out, f)
	}
	return out, nil
}

// builder collects changes in a deployable order: new objects, rule
// extensions, rule deletions, then object deletions (groups first).
type builder struct {
	fw            *firemon.Firewall
	cfg           *firemon.Config
	cat           *design.Catalog
	extend        []design.Change
	deleteRules   map[string]bool
	deleteObjects []objectDeletion
	affected      []*firemon.SecurityRule // rules whose traffic must keep its decisions
	merged        []mergeCheck
}

// mergeCheck is what the kept rule of a merge must match afterwards.
type mergeCheck struct {
	keep string
	want traffic.Region
}

func newBuilder(fw *firemon.Firewall, naming design.Naming) *builder {
	return &builder{fw: fw, cfg: fw.Config(), cat: design.NewCatalog(fw, naming), deleteRules: map[string]bool{}}
}

func (b *builder) add(f Finding) error {
	switch f.Category {
	case CategoryRedundant:
		for _, id := range f.Rules {
			r, ok := b.fw.Rule(id)
			if !ok {
				return fmt.Errorf("%w %q", ErrUnknownRule, id)
			}
			b.affect(r)
			b.deleteRules[id] = true
		}
	case CategoryNeverMatches, CategoryIncomplete, CategoryDisabled, CategoryExpired:
		for _, id := range f.Rules {
			r, ok := b.fw.Rule(id)
			if !ok {
				return fmt.Errorf("%w %q", ErrUnknownRule, id)
			}
			b.affect(r)
			b.deleteRules[id] = true
		}
	case CategoryMergeable:
		return b.merge(f.Merge)
	case CategoryUnusedObject:
		for _, o := range f.Objects {
			if err := b.deleteObject(o); err != nil {
				return err
			}
		}
	case CategoryUnset, CategoryEmptyObject, CategoryShadowed, CategoryBroad, CategoryZeroHit, CategoryDuplicateObject, CategoryNoLog:
		return fmt.Errorf("%w: %s", ErrNotSafe, f.ID)
	}
	return nil
}

// merge extends the kept rule with the removed rules' sets and deletes them.
func (b *builder) merge(m *Merge) error {
	keep, ok := b.fw.Rule(m.Keep)
	if !ok {
		return fmt.Errorf("%w %q", ErrUnknownRule, m.Keep)
	}
	var addr traffic.AddressSet
	var svc traffic.ServiceSet
	want := traffic.NewRegion(keep.Match())
	for _, id := range m.Remove {
		r, ok := b.fw.Rule(id)
		if !ok {
			return fmt.Errorf("%w %q", ErrUnknownRule, id)
		}
		b.affect(r)
		want = want.Add(r.Match())
		b.deleteRules[id] = true
		switch m.Field {
		case design.FieldSource:
			addr = addr.Union(r.Match().Src)
		case design.FieldDestination:
			addr = addr.Union(r.Match().Dst)
		case design.FieldService:
			svc = svc.Union(r.Match().Service)
		case design.FieldUnset:
		}
	}
	b.affect(keep)
	b.merged = append(b.merged, mergeCheck{keep: m.Keep, want: want})
	var names []string
	switch m.Field {
	case design.FieldSource, design.FieldDestination:
		names = b.cat.AddressNames(addr.Subtract(fieldSet(keep.Match(), m.Field)))
	case design.FieldService:
		names = b.cat.ServiceNames(svc.Subtract(keep.Match().Service))
	case design.FieldUnset:
		return fmt.Errorf("converge: merge into %q without a field", m.Keep)
	}
	if len(names) > 0 {
		b.extend = append(b.extend, design.ExtendRule{RuleID: m.Keep, Field: m.Field, Names: names})
	}
	return nil
}

func fieldSet(s traffic.Space, f design.Field) traffic.AddressSet {
	if f == design.FieldSource {
		return s.Src
	}
	return s.Dst
}

// deleteObject records the deletion of an object with its definition.
func (b *builder) deleteObject(o firemon.ObjectRef) error {
	var ch design.Change
	switch o.Kind {
	case firemon.ObjectKindAddress:
		if i := slices.IndexFunc(b.cfg.Addresses, func(a firemon.Address) bool { return a.Name == o.Name }); i >= 0 {
			ch = design.DeleteAddress{Address: b.cfg.Addresses[i]}
		}
	case firemon.ObjectKindAddressGroup:
		if i := slices.IndexFunc(b.cfg.AddressGroups, func(g firemon.AddressGroup) bool { return g.Name == o.Name }); i >= 0 {
			ch = design.DeleteAddressGroup{Group: b.cfg.AddressGroups[i]}
		}
	case firemon.ObjectKindService:
		if i := slices.IndexFunc(b.cfg.Services, func(s firemon.Service) bool { return s.Name == o.Name }); i >= 0 {
			ch = design.DeleteService{Service: b.cfg.Services[i]}
		}
	case firemon.ObjectKindServiceGroup:
		if i := slices.IndexFunc(b.cfg.ServiceGroups, func(g firemon.ServiceGroup) bool { return g.Name == o.Name }); i >= 0 {
			ch = design.DeleteServiceGroup{Group: b.cfg.ServiceGroups[i]}
		}
	case firemon.ObjectKindSchedule:
		if i := slices.IndexFunc(b.cfg.Schedules, func(s firemon.Schedule) bool { return s.Name == o.Name }); i >= 0 {
			ch = design.DeleteSchedule{Schedule: b.cfg.Schedules[i]}
		}
	case firemon.ObjectKindUnset:
	}
	if ch == nil {
		return fmt.Errorf("converge: unknown object %s", o)
	}
	b.deleteObjects = append(b.deleteObjects, objectDeletion{ref: o, change: ch})
	return nil
}

// affect records a rule whose traffic must keep its decisions, once.
func (b *builder) affect(r *firemon.SecurityRule) {
	if !slices.Contains(b.affected, r) {
		b.affected = append(b.affected, r)
	}
}

// objectDeletion is a deletion with the object it removes.
type objectDeletion struct {
	ref    firemon.ObjectRef
	change design.Change
}

// changes returns the changes in order. Each deleted rule records the next
// rule of the original order, so that a rollback, which runs in reverse,
// puts every rule back in place.
func (b *builder) changes() []design.Change {
	out := slices.Concat(b.cat.Created(), b.extend)
	rules := b.cfg.Rules
	for i, r := range rules {
		if !b.deleteRules[r.ID] {
			continue
		}
		next := ""
		if i+1 < len(rules) {
			next = rules[i+1].ID
		}
		out = append(out, design.DeleteRule{Rule: r, Next: next})
	}
	// Objects go in the reference graph's order, whatever order they were
	// selected in: users before the groups' members.
	order := map[firemon.ObjectRef]int{}
	for i, o := range b.fw.References().Unused() {
		order[o] = i
	}
	slices.SortStableFunc(b.deleteObjects, func(x, y objectDeletion) int { return cmp.Compare(order[x.ref], order[y.ref]) })
	for _, d := range b.deleteObjects {
		out = append(out, d.change)
	}
	return out
}

// verify compares each affected rule's possible traffic across all relevant
// time states. Merged rules must also preserve the union of their matches.
func verify(ctx context.Context, fw, after *firemon.Firewall, affected []*firemon.SecurityRule, merged []mergeCheck, at time.Time, workers int) error {
	for _, m := range merged {
		r, ok := after.Rule(m.keep)
		if !ok || !(withinRegion(traffic.NewRegion(r.Match()), m.want) && withinRegion(m.want, traffic.NewRegion(r.Match()))) {
			return fmt.Errorf("%w: merged rule %s does not match exactly what it replaces", ErrPolicyChanged, m.keep)
		}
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
	for _, pair := range pairsOf(r, zones) {
		if err := ctx.Err(); err != nil {
			return err
		}
		a := before.EvaluateContext(ctx, pair.from, pair.to, r.Bound(), at)
		b := after.EvaluateContext(ctx, pair.from, pair.to, r.Bound(), at)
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
	outcome   query.Outcome
	treatment treatment
}

func treatmentRegions(p query.Path) map[disposition][]traffic.Space {
	regions := make(map[disposition][]traffic.Space)
	for _, d := range p.Decisions {
		key := disposition{outcome: d.Outcome}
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

// zoneNames returns the zones with interfaces, or every zone when none
// has: traffic only enters and leaves through interfaces.
func zoneNames(cfg *firemon.Config) []string {
	bound := map[string]bool{}
	for _, i := range cfg.Interfaces {
		bound[i.Zone] = true
	}
	var out, all []string
	for _, z := range cfg.Zones {
		all = append(all, z.Name)
		if bound[z.Name] {
			out = append(out, z.Name)
		}
	}
	switch {
	case len(out) > 0:
		return out
	case len(all) > 0:
		return all
	default:
		return []string{""}
	}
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
