package audit

import (
	"cmp"
	"context"
	"slices"
	"strings"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// Options configures an audit. The zero value audits at time.Now with a
// budget of DefaultMaxSpaces per rule.
type Options struct {
	Now       func() time.Time
	MaxSpaces int
}

// DefaultMaxSpaces bounds the remainder tracked for one rule.
const DefaultMaxSpaces = 5000

// Run audits fw.
func Run(fw *firemon.Firewall, opts Options) Report {
	r, _ := RunContext(context.Background(), fw, opts)
	return r
}

// RunContext audits fw and stops comparing rules when ctx is canceled.
func RunContext(ctx context.Context, fw *firemon.Firewall, opts Options) (Report, error) {
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	now := time.Now
	if opts.Now != nil {
		now = opts.Now
	}
	budget := opts.MaxSpaces
	if budget <= 0 {
		budget = DefaultMaxSpaces
	}
	at := now()
	var r Report
	rules := fw.Rules()
	sure := make([]bool, len(rules))
	for i, rule := range rules {
		if err := ctx.Err(); err != nil {
			return Report{}, err
		}
		sure[i] = certain(rule, at)
	}
	for i, rule := range rules {
		if err := ctx.Err(); err != nil {
			return Report{}, err
		}
		r.Findings = append(r.Findings, ruleFindings(rule, at)...)
		if !sure[i] || rule.Match().IsEmpty() {
			continue
		}
		f, complete := shadowing(ctx, rule, rules[:i], sure[:i], budget, at)
		if !complete {
			r.Incomplete = append(r.Incomplete, rule.ID())
		}
		if f != nil {
			r.Findings = append(r.Findings, *f)
		}
	}
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	r.Findings = append(r.Findings, objectFindings(fw)...)
	if err := ctx.Err(); err != nil {
		return Report{}, err
	}
	return r, nil
}

// certain reports whether a rule's match is exact, enabled and
// unscheduled, so it is in effect at every instant. A rule restricted only
// by applications counts: its five-tuple match is exact, and coverage
// compares its applications (covers).
func certain(r *firemon.SecurityRule, at time.Time) bool {
	exact := r.Decidable() || (r.DecidableWithout(firemon.IssueKindApplication) && !r.DefaultPorts())
	return exact && !r.Scheduled() && !r.InactiveAt(at)
}

func ruleFindings(r *firemon.SecurityRule, at time.Time) []Finding {
	spec := r.Spec()
	var out []Finding
	switch {
	case spec.Incomplete != "":
		return []Finding{{Kind: KindIncomplete, Rule: r.ID(), Detail: spec.Incomplete}}
	case spec.Disabled:
		out = append(out, Finding{Kind: KindDisabled, Rule: r.ID()})
	case r.ExpiredAt(at):
		out = append(out, Finding{Kind: KindExpired, Rule: r.ID()})
	}
	if !r.Decidable() && !r.Conditional() {
		// Rules by application, user, URL category or domain are settled
		// by a query's premises (ADR 0017); only the rest is undecidable.
		out = append(out, Finding{Kind: KindUndecidable, Rule: r.ID(), Detail: joinIssues(r.Issues())})
	}
	m := r.Match()
	if r.Decidable() && m.IsEmpty() {
		out = append(out, Finding{Kind: KindNeverMatches, Rule: r.ID(), Detail: "an operand is empty"})
	}
	if r.Action() == firemon.ActionPermit && r.Decidable() && !spec.Disabled && anyFamily(m.Src, m.Dst) && m.Service.IsAny() {
		out = append(out, Finding{Kind: KindPermitAny, Rule: r.ID(), Detail: "zones " + zones(spec.From) + " -> " + zones(spec.To)})
	}
	return out
}

// shadowing finds the earlier rules covering r on every zone pair r applies
// to. It returns nil when part of r remains reachable.
// sure tells which earlier rules are certain.
func shadowing(ctx context.Context, r *firemon.SecurityRule, earlier []*firemon.SecurityRule, sure []bool, budget int, at time.Time) (*Finding, bool) {
	if !projectionsCovered(ctx, r, earlier, sure) {
		return nil, true // some packet of r no earlier rule can match
	}
	remaining := traffic.NewRegion(r.Match())
	f := Finding{Kind: KindRedundant, Rule: r.ID()}
	for i, e := range earlier {
		if ctx.Err() != nil {
			return nil, false
		}
		if remaining.IsEmpty() {
			break
		}
		if !sure[i] || !covers(e, r) {
			if possibleOpposite(e, r, remaining, at) {
				f.By = append(f.By, e.ID())
				f.Kind, f.Detail = KindShadowed, possibleShadow
			}
			continue
		}
		if !remaining.Overlaps(e.Match()) {
			continue
		}
		f.By = append(f.By, e.ID())
		if e.Action() != r.Action() {
			f.Kind = KindShadowed
		}
		remaining = remaining.Subtract(e.Match())
		if remaining.Len() > budget {
			// Reordering can prove total coverage, but only device order
			// can rule out an earlier, opposite first match.
			proof, complete := coveredAnyOrder(ctx, r, earlier, sure, budget)
			if len(proof) == 0 {
				return nil, complete
			}
			attributeProof(&f, r, earlier[i+1:], proof, remaining, at)
			return &f, true
		}
	}
	if !remaining.IsEmpty() {
		return nil, true
	}
	return &f, true
}

// attributeProof retains the ordered witnesses and possible opposite actions
// up to the rule where the fallback established complete coverage.
func attributeProof(f *Finding, r *firemon.SecurityRule, later, proof []*firemon.SecurityRule, remaining traffic.Region, at time.Time) {
	last := proof[len(proof)-1].RuleNumber()
	witnesses := make(map[*firemon.SecurityRule]bool, len(proof))
	for _, e := range proof {
		witnesses[e] = true
	}
	for _, e := range later {
		if e.RuleNumber() > last {
			return
		}
		if witnesses[e] || possibleOpposite(e, r, remaining, at) {
			f.By = append(f.By, e.ID())
			if e.Action() != r.Action() {
				f.Kind, f.Detail = KindShadowed, possibleShadow
			}
		}
	}
}

const possibleShadow = "an earlier opposite action may decide part of the covered traffic"

// Even a rule that cannot prove coverage of the entire scope may intercept
// some applications or zone pairs before the rules which prove coverage.
func possibleOpposite(e, r *firemon.SecurityRule, remaining traffic.Region, at time.Time) bool {
	if e.Action() == r.Action() || e.Ignored() || e.ExpiredAt(at) || !remaining.Overlaps(e.Bound()) ||
		!e.OverlapsApplications(r) || e.Scope() != firemon.ZoneScopeAny && r.Scope() != firemon.ZoneScopeAny && e.Scope() != r.Scope() {
		return false
	}
	from, to := e.Zones()
	rFrom, rTo := r.Zones()
	sources, ok := commonZones(from, rFrom)
	if !ok {
		return false
	}
	destinations, ok := commonZones(to, rTo)
	if !ok {
		return false
	}
	scope := cmp.Or(e.Scope(), r.Scope())
	if scope == firemon.ZoneScopeIntra {
		return zonesOverlap(sources, destinations)
	}
	if scope == firemon.ZoneScopeInter && len(sources) == 1 && len(destinations) == 1 {
		return sources[0] != destinations[0]
	}
	return true
}

// commonZones returns the intersection. An empty list with ok=true means
// both operands are unrestricted. ok=false means their explicit lists are disjoint.
func commonZones(a, b []string) ([]string, bool) {
	if len(a) == 0 {
		return b, true
	}
	if len(b) == 0 {
		return a, true
	}
	var common []string
	for _, z := range a {
		if slices.Contains(b, z) && !slices.Contains(common, z) {
			common = append(common, z)
		}
	}
	return common, len(common) > 0
}

func zonesOverlap(a, b []string) bool {
	return len(a) == 0 || len(b) == 0 || slices.ContainsFunc(a, func(z string) bool { return slices.Contains(b, z) })
}

// projectionsCovered is a cheap, exact test that r is not covered: the
// earlier rules that may cover it must together hold its sources, its
// destinations and its services, each dimension on its own. A source no
// earlier rule names is a packet of r nothing before it matches. Broad
// rules ("any to any") end here instead of in a region that splits into
// thousands of pieces.
func projectionsCovered(ctx context.Context, r *firemon.SecurityRule, earlier []*firemon.SecurityRule, sure []bool) bool {
	m := r.Match()
	var src, dst traffic.AddressSet
	var svc traffic.ServiceSet
	for i, e := range earlier {
		if ctx.Err() != nil {
			return false
		}
		if !sure[i] || !covers(e, r) {
			continue
		}
		em := e.Match()
		if !em.Overlaps(m) {
			continue
		}
		src, dst, svc = src.Union(em.Src.Intersect(m.Src)), dst.Union(em.Dst.Intersect(m.Dst)), svc.Union(em.Service.Intersect(m.Service))
	}
	return src.ContainsSet(m.Src) && dst.ContainsSet(m.Dst) && svc.ContainsSet(m.Service)
}

// covers reports whether e applies to every zone pair r applies to and to
// every application r matches: e matches any application, or r names
// applications that e all admits (directly or through a group).
func covers(e, r *firemon.SecurityRule) bool {
	if apps := e.Applications(); len(apps) > 0 {
		rApps := r.Applications()
		if len(rApps) == 0 {
			return false
		}
		for _, a := range rApps {
			if !e.MatchesApplication(a) {
				return false
			}
		}
	}
	return zonesCover(e, r)
}

// zonesCover reports whether e applies to every zone pair r applies to.
func zonesCover(e, r *firemon.SecurityRule) bool {
	eFrom, eTo := e.Zones()
	rFrom, rTo := r.Zones()
	return zoneSuperset(eFrom, rFrom) && zoneSuperset(eTo, rTo) && r.Scope().Covers(e.Scope())
}

func zoneSuperset(outer, inner []string) bool {
	if len(outer) == 0 {
		return true
	}
	if len(inner) == 0 {
		return false
	}
	for _, z := range inner {
		if !slices.Contains(outer, z) {
			return false
		}
	}
	return true
}

func zones(z []string) string {
	if len(z) == 0 {
		return "any"
	}
	return strings.Join(z, ",")
}

func joinIssues(issues []firemon.Issue) string {
	parts := make([]string, len(issues))
	for i, is := range issues {
		parts[i] = is.Reason
	}
	return strings.Join(parts, "; ")
}

// anyFamily reports whether src and dst both hold every address of one
// family.
func anyFamily(src, dst traffic.AddressSet) bool {
	for _, all := range []traffic.AddressSet{traffic.AnyIPv4(), traffic.AnyIPv6()} {
		if src.ContainsSet(all) && dst.ContainsSet(all) {
			return true
		}
	}
	return false
}

// coveredAnyOrder proves coverage even when the device-order subtraction
// fragments past the budget. Its witnesses are returned in device order.
func coveredAnyOrder(ctx context.Context, r *firemon.SecurityRule, earlier []*firemon.SecurityRule, sure []bool, budget int) ([]*firemon.SecurityRule, bool) {
	m := r.Match()
	type candidate struct {
		rule   *firemon.SecurityRule
		volume float64
	}
	var cands []candidate
	for i, e := range earlier {
		if ctx.Err() != nil {
			return nil, false
		}
		if sure[i] && covers(e, r) && e.Match().Overlaps(m) {
			if e.Match().ContainsSpace(m) {
				return []*firemon.SecurityRule{e}, true
			}
			cands = append(cands, candidate{rule: e, volume: volume(e.Match().Intersect(m))})
		}
	}
	slices.SortStableFunc(cands, func(a, b candidate) int {
		return cmp.Compare(b.volume, a.volume)
	})
	remaining := traffic.NewRegion(m)
	var used []*firemon.SecurityRule
	for _, c := range cands {
		if ctx.Err() != nil {
			return nil, false
		}
		e := c.rule
		if remaining.IsEmpty() {
			break
		}
		if !remaining.Overlaps(e.Match()) {
			continue
		}
		used = append(used, e)
		remaining = remaining.Subtract(e.Match())
		if remaining.Len() > budget {
			return nil, false
		}
	}
	if !remaining.IsEmpty() {
		return nil, true
	}
	slices.SortFunc(used, func(a, b *firemon.SecurityRule) int { return cmp.Compare(a.RuleNumber(), b.RuleNumber()) })
	return used, true
}

// volume estimates how much traffic a space holds, for ordering.
func volume(s traffic.Space) float64 {
	count := func(a traffic.AddressSet) float64 {
		var n float64
		for _, rg := range a.Ranges() {
			from, to := rg.From().As16(), rg.To().As16()
			n += float64(uint32(to[12])<<24|uint32(to[13])<<16|uint32(to[14])<<8|uint32(to[15])) -
				float64(uint32(from[12])<<24|uint32(from[13])<<16|uint32(from[14])<<8|uint32(from[15])) + 1
		}
		return n
	}
	ports := 0.0
	for rg := range s.Service.All() {
		ports += float64(int(rg.ProtocolHigh)-int(rg.ProtocolLow)+1) * float64(int(rg.Dst.High)-int(rg.Dst.Low)+1)
	}
	return count(s.Src) * count(s.Dst) * ports
}
