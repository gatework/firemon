package converge

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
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
	if slices.ContainsFunc(chosen, func(f Finding) bool { return len(f.Rules) > 0 || f.Merge != nil }) {
		if ids := duplicateIDs(fw); len(ids) > 0 {
			return nil, fmt.Errorf("%w: %s", ErrDuplicateRuleIDs, strings.Join(ids, ","))
		}
	}
	b := newBuilder(fw, opts.Naming)
	at := now()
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
		if err := b.add(f, at); err != nil {
			return nil, err
		}
	}
	ids := make([]string, len(chosen))
	for i, f := range chosen {
		ids[i] = f.ID
	}
	affected, merged, workers := b.affected, b.merged, opts.Workers
	return design.NewCleanupPlanContext(ctx, fw, b.changes(), at, func(ctx context.Context, before, after *firemon.Firewall, at time.Time) error {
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

func (b *builder) add(f Finding, at time.Time) error {
	switch f.Category {
	case CategoryRedundant, CategoryNeverMatches, CategoryIncomplete, CategoryDisabled, CategoryExpired:
		for _, id := range f.Rules {
			r, ok := b.fw.Rule(id)
			if !ok {
				return fmt.Errorf("%w %q", ErrUnknownRule, id)
			}
			b.affect(r)
			b.deleteRules[id] = true
		}
	case CategoryMergeable:
		return b.merge(f.Merge, at)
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
func (b *builder) merge(m *Merge, at time.Time) error {
	if m == nil || m.Keep == "" || len(m.Remove) == 0 {
		return fmt.Errorf("%w: incomplete merge", ErrNotSafe)
	}
	keep, ok := b.fw.Rule(m.Keep)
	if !ok {
		return fmt.Errorf("%w %q", ErrUnknownRule, m.Keep)
	}
	// A Report may have been assembled by the caller. Re-establish the
	// merge class before adding a disabled or conditional selector to a rule.
	if !mergeEligible(keep, nil, at) {
		return fmt.Errorf("%w: cannot extend rule %q", ErrNotSafe, m.Keep)
	}
	class := mergeKey(keep)
	var addr traffic.AddressSet
	var svc traffic.ServiceSet
	want := traffic.NewRegion(keep.Match())
	for _, id := range m.Remove {
		r, ok := b.fw.Rule(id)
		if !ok {
			return fmt.Errorf("%w %q", ErrUnknownRule, id)
		}
		field, differs := differing(keep.Match(), r.Match())
		if !mergeEligible(r, nil, at) || r.RuleNumber() <= keep.RuleNumber() ||
			mergeKey(r) != class || !differs || field != m.Field {
			return fmt.Errorf("%w: rules %q and %q cannot be merged", ErrNotSafe, m.Keep, id)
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
	if reason := b.fw.References().CleanupIssue(o); reason != "" {
		return fmt.Errorf("%w: %s: %s", ErrNotSafe, o, reason)
	}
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
