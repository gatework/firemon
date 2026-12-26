package query

import (
	"cmp"
	"slices"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// natLists returns the NAT rule lists in the order they apply: one list by
// precedence on single-order vendors, the destination list then the source
// list on the others.
func (e *Engine) natLists() [][]*firemon.NATRule {
	if e.fw.Semantics().NATOrder == firemon.NATOrderSingle {
		all := e.fw.NATRules()
		slices.SortStableFunc(all, func(a, b *firemon.NATRule) int { return cmp.Compare(a.Spec().Precedence, b.Spec().Precedence) })
		return [][]*firemon.NATRule{all}
	}
	dst := e.fw.NATRulesFor(firemon.NATKindDestination)
	var src []*firemon.NATRule
	for _, r := range e.fw.NATRulesFor(firemon.NATKindSource) {
		if !slices.Contains(dst, r) {
			src = append(src, r)
		}
	}
	return [][]*firemon.NATRule{dst, src}
}

func ruleUses(r *firemon.NATRule, i int, list []*firemon.NATRule, addr traffic.AddressSet, svc traffic.ServiceSet, interfaceAddress bool) []NATUse {
	m := r.Bound()
	internal := m.Service // the destination service after translation
	if port := r.Spec().TranslatedDestination.Port; port != 0 {
		internal = m.Service.WithDestinationPort(port)
	}
	if !m.Service.Overlaps(svc) && !internal.Overlaps(svc) {
		return nil
	}
	spec := r.Spec()
	base := NATUse{Rule: r, RuleID: spec.ID, Match: r.Match(), RuleNumber: r.RuleNumber(),
		VirtualRouter: spec.VirtualRouter, EgressInterface: spec.Egress, From: slices.Clone(spec.From), To: slices.Clone(spec.To)}
	base.State, base.ShadowedBy = ruleState(r, list[:i])
	var out []NATUse
	add := func(role NATRole, side firemon.NATKind) {
		u := base
		u.Role, u.Side = role, side
		u.Mode = r.Translation(side).Mode
		u.Translated = r.Translated(side)
		if side == firemon.NATKindSource && u.Mode == firemon.TranslationModeInterface && u.Translated.IsEmpty() {
			u.Interface = cmp.Or(r.Translation(side).Interface, r.Spec().Egress)
		}
		u.Service = u.Match.Service
		if side == firemon.NATKindDestination && spec.TranslatedDestination.Port != 0 {
			u.Service = u.Service.WithDestinationPort(spec.TranslatedDestination.Port)
		}
		out = append(out, u)
	}
	switch {
	case r.Exempts():
		if m.Src.Overlaps(addr) {
			add(NATRoleExempt, spec.TableSide())
			out[len(out)-1].LookupSide = firemon.NATKindSource
		}
		if m.Dst.Overlaps(addr) {
			add(NATRoleExempt, spec.TableSide())
			out[len(out)-1].LookupSide = firemon.NATKindDestination
		}
		return out
	case r.Translates(firemon.NATKindDestination):
		if m.Dst.Overlaps(addr) && m.Service.Overlaps(svc) {
			add(NATRoleInbound, firemon.NATKindDestination)
		}
		if r.Translated(firemon.NATKindDestination).Overlaps(addr) && internal.Overlaps(svc) {
			add(NATRolePublished, firemon.NATKindDestination)
		}
	}
	if m.Service.Overlaps(svc) && r.Translates(firemon.NATKindSource) && r.Translation(firemon.NATKindSource).Mode != firemon.TranslationModeNone {
		if m.Src.Overlaps(addr) {
			add(NATRoleOutbound, firemon.NATKindSource)
		}
		pool := r.Translated(firemon.NATKindSource)
		if pool.Overlaps(addr) || (pool.IsEmpty() && interfaceAddress && r.Translation(firemon.NATKindSource).Mode == firemon.TranslationModeInterface) {
			add(NATRolePool, firemon.NATKindSource)
		}
	}
	return out
}

// ruleState says whether a rule takes effect after the rules before it in
// its list: an enabled, exact earlier rule for the same zones that matches
// all of its traffic takes it first.
func ruleState(r *firemon.NATRule, before []*firemon.NATRule) (NATState, string) {
	switch {
	case r.Spec().Disabled:
		return NATStateDisabled, ""
	case !r.Decidable():
		return NATStatePossible, ""
	}
	for _, e := range before {
		s := e.Spec()
		if s.Disabled || !e.Decidable() {
			continue
		}
		if (s.VirtualRouter == "" || s.VirtualRouter == r.Spec().VirtualRouter) && zonesCover(s.From, r.Spec().From) && zonesCover(s.To, r.Spec().To) && (s.Egress == "" || s.Egress == r.Spec().Egress) &&
			e.Match().ContainsSpace(r.Match()) {
			return NATStateShadowed, s.ID
		}
	}
	return NATStateActive, ""
}

// zonesCover reports whether zone list a admits every zone b does; empty
// means any.
func zonesCover(a, b []string) bool {
	if len(a) == 0 {
		return true
	}
	if len(b) == 0 {
		return false
	}
	for _, z := range b {
		if !slices.Contains(a, z) {
			return false
		}
	}
	return true
}

func (e *Engine) staticUses(m *firemon.StaticMapping, addr traffic.AddressSet) []NATUse {
	state := NATStateActive
	switch {
	case m.Spec().Disabled:
		state = NATStateDisabled
	case !m.Decidable():
		state = NATStatePossible
	}
	spec := m.Spec()
	base := NATUse{Static: m, RuleID: spec.ID, RuleNumber: m.RuleNumber(), State: state, Service: traffic.AnyService(),
		VirtualRouter: spec.VirtualRouter, From: slices.Clone(spec.From), MappedZones: slices.Clone(spec.Zones)}
	var out []NATUse
	if inside := m.Real().Intersect(addr); !inside.IsEmpty() {
		u := base
		u.Role, u.Side = NATRolePublished, firemon.NATKindDestination
		u.Match = traffic.Space{Src: traffic.AnyAddress(), Dst: m.ToMapped(inside), Service: traffic.AnyService()}
		u.Translated = inside
		out = append(out, u)
	}
	sem := e.fw.Semantics()
	if inside := sem.PolicyAddresses(m.Real()).Intersect(addr); !spec.InboundOnly && !inside.IsEmpty() {
		u := base
		u.Role, u.Side = NATRoleOutbound, firemon.NATKindSource
		u.Match = traffic.Space{Src: inside, Dst: traffic.AnyAddress(), Service: traffic.AnyService()}
		u.Translated = m.ToMapped(inside)
		out = append(out, u)
	}
	if mapped := sem.PolicyAddresses(m.Mapped()).Intersect(addr); !mapped.IsEmpty() {
		u := base
		u.Role, u.Side = NATRoleInbound, firemon.NATKindDestination
		u.Match = traffic.Space{Src: traffic.AnyAddress(), Dst: mapped, Service: traffic.AnyService()}
		u.Translated = m.ToReal(mapped)
		out = append(out, u)
		// Source translation pools retain literal addresses.
		if mapped = mapped.Intersect(m.Mapped()); !m.Spec().InboundOnly && !mapped.IsEmpty() {
			u.Role, u.Side = NATRolePool, firemon.NATKindSource
			u.Match.Src, u.Match.Dst = m.ToReal(mapped), traffic.AnyAddress()
			u.Translated = mapped
			out = append(out, u)
		}
	}
	return out
}

// addressZones returns the zones the firewall routes addr to, in its
// requested routing context; empty when it routes it nowhere.
func (e *Engine) addressZones(vr string, addr traffic.AddressSet) []string {
	egress, missed := e.fw.Forward(vr, addr)
	var out []string
	if !missed.IsEmpty() {
		out = append(out, "")
	}
	for _, x := range egress {
		if x.Zone != "" && !slices.Contains(out, x.Zone) {
			out = append(out, x.Zone)
		}
	}
	return out
}

// A wildcard match is relevant in the zones on its own side. Explicit
// address references are retained even when routing evidence is absent.
func relevant(u NATUse, addr traffic.AddressSet, zones []string) bool {
	m := u.lookupBound()
	switch u.Role {
	case NATRoleOutbound:
		return lookupSide(m.Src, addr, u.From, zones)
	case NATRoleExempt:
		if u.LookupSide == firemon.NATKindDestination {
			return lookupSide(m.Dst, addr, u.To, zones)
		}
		return lookupSide(m.Src, addr, u.From, zones)
	case NATRoleInbound, NATRolePublished, NATRolePool, NATRoleUnset:
	}
	return true
}

func lookupSide(side, addr traffic.AddressSet, allowed, zones []string) bool {
	if !side.Overlaps(addr) {
		return false
	}
	if !isAny(side) || len(allowed) == 0 || len(zones) == 0 || slices.Contains(zones, "") {
		return true
	}
	return slices.ContainsFunc(zones, func(z string) bool { return slices.Contains(allowed, z) })
}
