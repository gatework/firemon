package query

import (
	"context"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// sourceNAT applies the post-policy source NAT of separate-order vendors
// to one path: the first matching rule per packet, after routing.
func (e *Engine) sourceNAT(ctx context.Context, p *Path, s traffic.Space, in, out hop) {
	remaining := traffic.NewRegion(s)
	more := func() bool {
		if ctx.Err() != nil || !TakeWork(ctx, remaining.Len()) {
			p.Incomplete = true
		}
		return !p.Incomplete && !remaining.IsEmpty()
	}
	for _, n := range e.fw.NATRulesFor(firemon.NATKindSource) {
		if !more() {
			return
		}
		remaining = e.sourceNATRule(p, n, remaining, in, out)
	}
	if !e.fw.Semantics().StaticNATFirst {
		for _, m := range e.fw.StaticMappings() {
			if !more() {
				return
			}
			remaining = e.sourceStatic(p, m, remaining, s, in, out)
		}
	}
}

// sourceStatic applies the outbound direction of one static mapping, first
// match like the rules: the sources it maps leave the rest.
func (e *Engine) sourceStatic(p *Path, m *firemon.StaticMapping, remaining traffic.Region, s traffic.Space, in, out hop) traffic.Region {
	spec := m.Spec()
	applies := zoneApplies(spec.From, spec.Zones, in.zone, out.zone)
	if spec.Disabled || spec.InboundOnly || !m.InVirtualRouter(in.vr) || applies == appliesNo {
		return remaining
	}
	sources, _ := m.MatchBounds()
	inside := traffic.Space{Src: sources, Dst: traffic.AnyAddress(), Service: traffic.AnyService()}
	part := remaining.Intersect(inside)
	if part.IsEmpty() {
		return remaining
	}
	if !m.Decidable() || applies == appliesMaybe {
		p.pendingSource = append(p.pendingSource, NATHit{Static: m, Space: part})
		return remaining.Subtract(inside)
	}
	p.SourceNAT = append(p.SourceNAT, NATHit{Static: m, Side: firemon.NATKindSource, Translated: m.ToMapped(s.Src.Intersect(m.Real())), RuleNumber: m.RuleNumber(), Space: part})
	return remaining.Subtract(inside)
}

// sourceNATRule applies one source NAT rule to the untranslated rest of a
// path and returns what is left for later rules.
func (e *Engine) sourceNATRule(p *Path, n *firemon.NATRule, remaining traffic.Region, in, out hop) traffic.Region {
	spec := n.Spec()
	iface := e.egressFits(spec.Egress, out)
	if !n.InVirtualRouter(in.vr) || iface == appliesNo {
		return remaining
	}
	applies := zoneApplies(spec.From, spec.To, in.zone, out.zone)
	switch {
	case applies == appliesNo:
		return remaining
	case spec.Disabled:
		if applies == appliesYes && !remaining.Intersect(n.Match()).IsEmpty() {
			p.NATSkipped = append(p.NATSkipped, NATRef{Rule: n})
		}
		return remaining
	case applies == appliesMaybe || iface == appliesMaybe || !n.Decidable():
		part := remaining.Intersect(n.Bound())
		if !part.IsEmpty() {
			p.pendingSource = append(p.pendingSource, NATHit{Rule: n, Space: part})
		}
		return remaining.Subtract(n.Bound())
	}
	hit := remaining.Intersect(n.Match())
	if hit.IsEmpty() {
		return remaining
	}
	if n.Exempts() {
		p.Exemptions = append(p.Exemptions, exemptHit(n, hit))
	} else {
		e.recordSourceNAT(p, NATHit{Rule: n, Side: firemon.NATKindSource, RuleNumber: n.RuleNumber(), Space: hit,
			Translated: n.Translated(firemon.NATKindSource)}, hit.Bounds().Src, out.iface)
	}
	return remaining.Subtract(n.Match())
}

func exemptHit(n *firemon.NATRule, space traffic.Region) NATHit {
	return NATHit{Rule: n, Side: n.Spec().TableSide(), RuleNumber: n.RuleNumber(), Space: space}
}

// recordSourceNAT resolves the egress address for this packet family before
// publishing a translation that another firewall may use as its source.
func (e *Engine) recordSourceNAT(p *Path, hit NATHit, src traffic.AddressSet, iface string) {
	if m := hit.offsetMapping(); m != nil {
		hit.Translated = m.ToMapped(src)
	}
	if hit.Translated.IsEmpty() && hit.Rule != nil && hit.Rule.Translation(firemon.NATKindSource).Mode == firemon.TranslationModeInterface {
		hit.Translated = e.interfaceAddresses(iface)
	}
	hit.Translated = familyOf(hit.Translated, src)
	if hit.Translated.IsEmpty() {
		// A single-list hit may carry pre-DNAT addresses. Its bounds are
		// the entire routed piece when both sides of the same rule translate.
		if p.DestinationNAT != nil && hit.Rule != nil && p.DestinationNAT.Rule == hit.Rule {
			hit.Space = traffic.NewRegion(p.Translated)
		}
		p.pendingSource = append(p.pendingSource, hit)
		return
	}
	p.SourceNAT = append(p.SourceNAT, hit)
}
