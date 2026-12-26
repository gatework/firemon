package query

import (
	"context"
	"slices"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// natEffect checks by evaluating the rule's own traffic whether the rule
// is the one that translates it: an earlier rule of the list that takes
// the traffic first makes it shadowed, whatever the static comparison
// said. Entries the evaluation cannot settle keep their state.
func (e *Engine) natEffect(ctx context.Context, u NATUse, arrivals []Request, bind func(Request) ([]Request, bool)) NATUse {
	if u.State == NATStateDisabled {
		return u
	}
	if len(e.gaps) != 0 {
		u.State, u.ShadowedBy = NATStatePossible, ""
		u.Review = append(u.Review, "evaluation incomplete")
		return u
	}
	if u.State == NATStatePossible {
		if u.Rule != nil {
			u.Review = append(u.Review, u.Rule.Issues()...)
		} else {
			u.Review = append(u.Review, u.Static.Issues()...)
		}
		return u
	}
	requests := arrivals
	if bind != nil {
		requests = nil
		for _, req := range arrivals {
			if ctx.Err() != nil {
				break
			}
			parts, conflict := bind(req)
			requests = append(requests, parts...)
			if conflict {
				u.Review = append(u.Review, "zone binding could not be verified")
			}
		}
	}
	cov := natCoverage{allShadowed: true, review: u.Review}
	for _, r := range requests {
		if ctx.Err() != nil {
			break
		}
		res, err := e.QueryContext(ctx, r)
		if err != nil || res.Incomplete {
			cov.review = append(cov.review, "evaluation incomplete")
			continue
		}
		if res.ZonesNeeded || len(res.UnknownZones) > 0 {
			cov.review = append(cov.review, "security zones unresolved")
		}
		e.recordNATPaths(&cov, u, r, res.Paths)
	}
	return cov.result(u)
}

type natCoverage struct {
	allShadowed    bool
	refs           []NATRef
	others, review []string
	matches        []NATMatch
}

func (cov *natCoverage) result(u NATUse) NATUse {
	u.Review = cov.review
	u.FirstMatches = cov.matches
	slices.Sort(u.Review)
	u.Review = slices.Compact(u.Review)
	switch {
	case len(u.Review) > 0:
		u.ConfirmedMatch = len(cov.matches) > 0
		u.State, u.ShadowedBy = NATStatePossible, ""
	case len(cov.matches) > 0 && len(cov.others) > 0:
		u.Shadowing = cov.refs
		u.State, u.ShadowedBy = NATStatePartiallyShadowed, strings.Join(cov.others, ",")
	case len(cov.matches) > 0:
		u.State, u.ShadowedBy = NATStateActive, ""
	case cov.allShadowed && len(cov.others) > 0:
		u.Shadowing = cov.refs
		u.State, u.ShadowedBy = NATStateShadowed, strings.Join(cov.others, ",")
	case u.State != NATStateShadowed:
		u.State = NATStatePossible
		u.Review = []string{"no verified first match on a forwarding path"}
	}
	return u
}

func (e *Engine) recordNATPaths(cov *natCoverage, u NATUse, r Request, paths []Path) {
	for _, p := range paths {
		eligible, maybe := e.lookupPathSpace(u, p, r)
		if maybe {
			cov.review = append(cov.review, "conditional forwarding or NAT")
		}
		if eligible.IsEmpty() {
			continue
		}
		if len(p.NATUncertain) > 0 || len(p.Conditions) > 0 {
			cov.review = append(cov.review, "conditional forwarding or NAT")
			continue
		}
		missing := e.recordFirstMatches(cov, u, p, eligible)
		if !missing.IsEmpty() {
			cov.allShadowed = false
			if u.State != NATStateShadowed {
				cov.review = append(cov.review, "no verified first match on a forwarding path")
			}
		}
	}
}

func (e *Engine) recordFirstMatches(cov *natCoverage, u NATUse, p Path, eligible traffic.Region) traffic.Region {
	missing := eligible
	for _, h := range e.lookupPathHits(p, u.Side) {
		for _, space := range h.Space.Spaces() {
			covered := eligible.Intersect(space)
			if covered.IsEmpty() {
				continue
			}
			switch {
			case h.Rule == u.Rule && h.Static == u.Static && h.Side == u.Side:
				for _, part := range covered.Spaces() {
					before := part
					if u.Side == firemon.NATKindSource && e.fw.Semantics().NATOrder != firemon.NATOrderSingle {
						before = p.destinationTranslation().Before(part)
					}
					cov.recordTranslation(p, h, before)
				}
			case e.natPrecedes(h, u):
				ref := NATRef{Rule: h.Rule, Static: h.Static}
				if id := ref.ID(); id != "" && !slices.Contains(cov.refs, ref) {
					cov.refs = append(cov.refs, ref)
					cov.others = append(cov.others, id)
				}
			default:
				continue
			}
			missing = missing.Subtract(space)
		}
	}
	return missing
}

// recordTranslation preserves both endpoints when one rule rewrites them
// together or when a destination translation is followed by separate source NAT.
func (cov *natCoverage) recordTranslation(p Path, h NATHit, before traffic.Space) {
	remaining := traffic.NewRegion(before)
	record := func(original, after traffic.Space, dynamicSourcePort bool) {
		m := NATMatch{Before: original, After: after, Address: h.Translated, ServiceAfter: after.Service, SourcePortDynamic: dynamicSourcePort,
			EgressInterface: p.Egress, EgressZone: p.To, PolicyRouteID: p.PolicyRoute}
		if !m.Address.IsEmpty() {
			if h.Side == firemon.NATKindSource {
				m.Address = after.Src
			} else {
				m.Address = after.Dst
			}
		}
		cov.addMatch(m)
	}
	for _, translation := range p.Translations() {
		for _, part := range remaining.Intersect(translation.Original).Spaces() {
			record(part, translation.Forward(part), translation.dynamicSourcePort)
		}
		remaining = remaining.Subtract(translation.Original)
	}
	for _, part := range remaining.Spaces() {
		record(part, part, false)
	}
}

// Address projections may merge along a single axis when it passes through
// unchanged or has one common translated range for both original ranges.
func mergeProjection(a, b, afterA, afterB traffic.AddressSet) bool {
	return afterA.Equal(afterB) || a.Equal(afterA) && b.Equal(afterB)
}

// Merge only one varying address dimension. Combining both would invent
// source/destination pairs that the device never translated.
func (cov *natCoverage) addMatch(m NATMatch) {
	if m.Before.IsEmpty() {
		return
	}
	for i := range cov.matches {
		prior := &cov.matches[i]
		if prior.EgressInterface != m.EgressInterface || prior.EgressZone != m.EgressZone || prior.PolicyRouteID != m.PolicyRouteID || !prior.Address.Equal(m.Address) ||
			prior.SourcePortDynamic != m.SourcePortDynamic || !prior.Before.Service.Equal(m.Before.Service) || !prior.ServiceAfter.Equal(m.ServiceAfter) {
			continue
		}
		if prior.Before.Src.Equal(m.Before.Src) && prior.After.Src.Equal(m.After.Src) && mergeProjection(prior.Before.Dst, m.Before.Dst, prior.After.Dst, m.After.Dst) {
			prior.After.Dst = prior.After.Dst.Union(m.After.Dst)
			prior.Before.Dst = prior.Before.Dst.Union(m.Before.Dst)
			return
		}
		if prior.Before.Dst.Equal(m.Before.Dst) && prior.After.Dst.Equal(m.After.Dst) && mergeProjection(prior.Before.Src, m.Before.Src, prior.After.Src, m.After.Src) {
			prior.After.Src = prior.After.Src.Union(m.After.Src)
			prior.Before.Src = prior.Before.Src.Union(m.Before.Src)
			return
		}
	}
	cov.matches = append(cov.matches, m)
}

// An overlapping later translation indicates that the candidate did not
// apply on this path, not that the later rule shadowed it.
func (e *Engine) natPrecedes(hit NATHit, u NATUse) bool {
	if e.fw.Semantics().NATOrder == firemon.NATOrderSingle || (u.Static == nil) == (hit.Static == nil) {
		return hit.RuleNumber < u.RuleNumber
	}
	return (hit.Static != nil) == e.fw.Semantics().StaticNATFirst
}

// A partially resolved selector still indexes possible matches. Its configured,
// resolved part remains available in Match; the upper bound only drives queries.
func (u NATUse) lookupBound() traffic.Space {
	if u.Rule != nil {
		return u.Rule.Bound()
	}
	return u.Match
}

func (u NATUse) lookupRequest(addr traffic.AddressSet, svc traffic.ServiceSet) Request {
	m := u.lookupBound()
	req := Request{Src: m.Src, Dst: m.Dst, Service: m.Service.Intersect(svc), VirtualRouter: u.VirtualRouter, Strict: true}
	switch u.Role {
	case NATRoleOutbound:
		req.Src = m.Src.Intersect(addr)
	case NATRoleInbound:
		req.Dst = m.Dst.Intersect(addr)
	case NATRolePublished:
		if u.Rule != nil {
			if mapping := u.Rule.OffsetMapping(u.Side); mapping != nil {
				req.Dst = req.Dst.Intersect(mapping.ToMapped(addr))
			}
		}
		if u.Rule != nil && u.Rule.Translation(firemon.NATKindDestination).Port != 0 {
			// The lookup names the backend port. Recover its possible public
			// ports while retaining the requested protocol and source ports.
			req.Service = rewriteDestinationPorts(m.Service.WithDestinationPort(u.Rule.Spec().TranslatedDestination.Port).Intersect(svc), m.Service)
		}
	case NATRoleExempt:
		if u.LookupSide == firemon.NATKindDestination {
			req.Dst = m.Dst.Intersect(addr)
		} else {
			req.Src = m.Src.Intersect(addr)
		}
	case NATRolePool:
		if u.Rule != nil {
			if mapping := u.Rule.OffsetMapping(u.Side); mapping != nil {
				req.Src = req.Src.Intersect(mapping.ToReal(addr))
			}
		}
	case NATRoleUnset:
	}
	return req
}

// lookupPathSpace checks the candidate's own selectors even when an earlier
// rule won first. DNAT compares the zone of the original destination. Separate
// post-routing SNAT instead compares the egress of the translated destination.
func (e *Engine) lookupPathSpace(u NATUse, p Path, r Request) (traffic.Region, bool) {
	if e.fw.Semantics().NATOrder == firemon.NATOrderSingle || u.Side == firemon.NATKindDestination || e.fw.Semantics().StaticNATFirst && u.Static != nil {
		r.natExit = p.natExit
		table, _ := e.fw.RoutingTable(r.VirtualRouter)
		entry := natEntry{rule: u.Rule, static: u.Static, inbound: u.Static != nil && u.Side == firemon.NATKindDestination}
		in := hop{vr: r.VirtualRouter, zone: p.From, iface: p.Ingress}
		hit, maybe, _ := e.classify(entry, p.Original, in, table, r)
		return traffic.DisjointRegion(hit...), len(maybe) > 0
	}
	from, to := u.From, u.To
	if u.Static != nil {
		to = u.MappedZones
	}
	zones := zoneApplies(from, to, p.From, p.To)
	iface := e.egressFits(u.EgressInterface, hop{vr: p.EgressVirtualRouter, zone: p.To, iface: p.Egress})
	if zones == appliesNo || iface == appliesNo {
		return traffic.Region{}, false
	}
	part := p.Translated.Intersect(u.Match)
	return traffic.NewRegion(part), !part.IsEmpty() && (zones == appliesMaybe || iface == appliesMaybe)
}

// A shared first-match table can be shadowed by a translation of either side.
func (e *Engine) lookupPathHits(p Path, side firemon.NATKind) []NATHit {
	single := e.fw.Semantics().NATOrder == firemon.NATOrderSingle
	var out []NATHit
	if h := p.DestinationNAT; h != nil {
		switch {
		case single || h.Side == side:
			out = append(out, *h)
		case h.Static != nil && e.fw.Semantics().StaticNATFirst:
			// The source table would see the post-DNAT packet. A static
			// match prevents that table from running.
			blocker := *h
			blocker.Space = traffic.NewRegion(p.Translated)
			out = append(out, blocker)
		}
	}
	for _, hits := range [][]NATHit{p.SourceNAT, p.Exemptions} {
		for _, h := range hits {
			if single || h.Side == side || h.Static != nil && e.fw.Semantics().StaticNATFirst {
				out = append(out, h)
			}
		}
	}
	return out
}
