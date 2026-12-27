package query

import (
	"context"
	"slices"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// routed is part of a piece with the egress policy-based routing chose
// for it (nil: the routing table decides) and the conditions under which
// that holds.
type routed struct {
	piece      natPiece
	out        *hop
	natExit    *hop // original exit to retain when DNAT triggers another route lookup
	action     firemon.PolicyRouteAction
	policy     string // policy route that chose out
	conditions []Condition
}

// policyRoute applies the policy routes bound to the ingress zone or
// interface, first match per packet, to a translated piece. An entry that
// cannot be decided offline (user groups, unresolved domains) splits the
// traffic into a branch that takes it, conditioned on the entry matching,
// and a branch that does not.
func (e *search) policyRoute(ctx context.Context, pc natPiece, in hop) []routed {
	rules := in.policyRoutes
	if rules == nil {
		rules = e.fw.PolicyRoutesFor(in.zone, in.iface)
	}
	work := []routed{{piece: pc}}
	if len(rules) == 0 {
		return work
	}
	var done []routed
	for _, r := range rules {
		if ctx.Err() != nil || e.tooMany(len(work)+len(done)) || !TakeWork(ctx, len(work)) {
			return nil
		}
		if vr := r.Spec().VirtualRouter; vr != "" && in.vr != "" && vr != in.vr {
			continue
		}
		var next []routed
		for _, w := range work {
			taken, rest := e.applyPolicyRoute(r, w)
			done = append(done, taken...)
			next = append(next, rest...)
			if e.tooMany(len(next) + len(done)) {
				return nil
			}
		}
		work = next
	}
	return fold(append(done, work...))
}

// sameForwarding compares the actual decision independently of its policy
// label. Each fold works on descendants of one NAT piece. Restricting that
// piece changes packet coordinates but preserves the translation evidence.
func sameForwarding(a, b routed) bool {
	return a.out != nil && b.out != nil && a.action == b.action && a.natExit == b.natExit &&
		a.out.vr == b.out.vr && a.out.iface == b.out.iface && a.out.zone == b.out.zone && a.out.nextHop == b.out.nextHop &&
		a.piece.dstHit == b.piece.dstHit && a.piece.srcHit == b.piece.srcHit && a.piece.exempt == b.piece.exempt &&
		a.piece.mapped == b.piece.mapped && a.piece.uncertainDestination == b.piece.uncertainDestination &&
		slices.Equal(a.piece.uncertain, b.piece.uncertain) && slices.Equal(a.piece.skipped, b.piece.skipped)
}

// fold removes conditions that do not matter: where both branches of an
// undecidable entry reach the same egress, the traffic takes it whether or
// not the entry matches.
func fold(parts []routed) []routed {
	for i := range parts {
		a := parts[i]
		n := len(a.conditions)
		if a.out == nil || n == 0 || !a.conditions[n-1].Matches {
			continue
		}
		for j := range parts {
			b := parts[j]
			if j == i || len(b.conditions) != n || !sameForwarding(a, b) ||
				!slices.Equal(b.conditions[:n-1], a.conditions[:n-1]) || b.conditions[n-1] != (Condition{PolicyRoute: a.conditions[n-1].PolicyRoute}) {
				continue
			}
			both := a.piece.translated.Intersect(b.piece.translated)
			if both.IsEmpty() {
				continue
			}
			merged := b.restrict(both)
			merged.conditions = slices.Clip(a.conditions[:n-1])
			if a.policy != b.policy {
				merged.policy = ""
			}
			var rest []routed
			rest = append(rest, a.restrictAll(a.piece.translated.Subtract(both))...)
			rest = append(rest, b.restrictAll(b.piece.translated.Subtract(both))...)
			out := slices.Concat(parts[:min(i, j)], parts[min(i, j)+1:max(i, j)], parts[max(i, j)+1:], []routed{merged}, rest)
			return fold(out)
		}
	}
	return parts
}

// routeView only settles supplied identities. An inferred application or
// an absent user cannot establish a device's actual forwarding decision.
func (e *search) routeView(r *firemon.PBRRule) view {
	v := view{match: r.Match(), bound: r.Bound(), decidable: true}
	conditions := r.Spec().Conditions
	for _, issue := range r.Issues() {
		match := appliesMaybe
		switch {
		case issue.Kind == firemon.IssueKindDestinationDomain && e.domain != "":
			continue
		case issue.Kind == firemon.IssueKindUser:
			users := firemon.ConditionValues(conditions, firemon.ConditionUser)
			if len(e.users) > 0 && len(users) > 0 {
				match = e.userMatch(users, e.users)
			}
		case issue.Kind == firemon.IssueKindApplication:
			match = e.routeApplication(firemon.ConditionValues(conditions, firemon.ConditionApplication))
		default:
			match = appliesMaybe
		}
		if match == appliesNo {
			return view{skip: true}
		}
		v.decidable = v.decidable && match == appliesYes
	}
	return v
}

func (e *search) routeApplication(apps []string) applicability {
	if e.member == "" || len(apps) == 0 {
		return appliesMaybe
	}
	result := appliesNo
	for _, a := range apps {
		if strings.EqualFold(a, e.member) {
			return appliesYes
		}
		if members, group := e.fw.ApplicationGroupMembers(a); group {
			if _, known := e.fw.ApplicationPorts(a); !known {
				result = appliesMaybe
			} else if anyFold(members, []string{e.member}) {
				return appliesYes
			}
		}
	}
	return result
}

// applyPolicyRoute splits one undecided part by one entry.
func (e *search) applyPolicyRoute(r *firemon.PBRRule, w routed) (taken, rest []routed) {
	s := w.piece.translated
	domain, resolved := e.domain, e.resolved
	v := e.routeView(r)
	if v.skip {
		return nil, []routed{w}
	}
	if domain != "" {
		covered, possible := r.DomainBounds(domain)
		v = domainView(v, covered, possible, resolved, s.Dst)
	}
	if v.skip {
		return nil, []routed{w}
	}
	match, bound, decidable := v.match, v.bound, v.decidable
	id := r.Spec().Policy + "/" + r.Spec().ID
	forward := func(t routed) []routed {
		t.policy, t.action = id, r.Spec().Action
		if t.action == firemon.PolicyRouteDiscard || t.action == firemon.PolicyRouteBypass {
			return []routed{t}
		}
		exits := r.Egresses()
		if len(exits) == 0 {
			t.out = &hop{prefixLen: -1}
			return []routed{t}
		}
		out := make([]routed, 0, len(exits))
		for _, exit := range exits {
			t.out = &hop{vr: exit.Route.VirtualRouter, zone: exit.Zone, iface: exit.Interface, prefixLen: -1, nextHop: exit.NextHop}
			out = append(out, t)
		}
		return out
	}
	if !decidable {
		maybe := s.Intersect(bound)
		if maybe.IsEmpty() {
			return nil, []routed{w}
		}
		// A literal IP selector still constrains the unknown DNS answer.
		// Keep complementary address sets on the two routing branches so
		// later security rules cannot match an impossible destination.
		if domain != "" && !resolved && r.DecidableFor(false) {
			hit, misses := maybe.Partition(r.Match(), nil)
			if hit.IsEmpty() {
				return nil, []routed{w}
			}
			yes := w.restrict(hit)
			yes.conditions = append(slices.Clip(w.conditions), Condition{PolicyRoute: id, Matches: true})
			rest := w.restrictAll(misses)
			for i := range rest {
				rest[i].conditions = append(slices.Clip(w.conditions), Condition{PolicyRoute: id})
			}
			return forward(yes), append(rest, w.restrictAll(s.Subtract(bound))...)
		}
		yes := w.restrict(maybe)
		yes.conditions = append(slices.Clip(w.conditions), Condition{PolicyRoute: id, Matches: true})
		no := w.restrict(maybe)
		no.conditions = append(slices.Clip(w.conditions), Condition{PolicyRoute: id})
		return forward(yes), append([]routed{no}, w.restrictAll(s.Subtract(bound))...)
	}
	hit := s.Intersect(match)
	if hit.IsEmpty() {
		return nil, []routed{w}
	}
	t := w.restrict(hit)
	return forward(t), w.restrictAll(s.Subtract(match))
}

// restrict narrows a routed part to space s of its translated traffic.
func (w routed) restrict(s traffic.Space) routed {
	out := w
	out.piece.original, out.piece.translated = s, s
	if w.piece.dstHit != nil {
		nat := Translation{Original: w.piece.original, Translated: w.piece.translated, target: w.piece.mapped}
		out.piece.original = nat.Before(s)
	}
	return out
}

func (w routed) restrictAll(spaces []traffic.Space) []routed {
	out := make([]routed, 0, len(spaces))
	for _, s := range spaces {
		out = append(out, w.restrict(s))
	}
	return out
}
