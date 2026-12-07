package query

import (
	"cmp"
	"context"
	"slices"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// natPiece is part of a request with the translations decided for it.
type natPiece struct {
	original             traffic.Space
	translated           traffic.Space
	exempt               *firemon.NATRule // first pre-routing exemption for this piece
	dstHit               *NATHit
	srcHit               *NATHit
	mapped               *firemon.StaticMapping // inbound static mapping, for narrowing
	uncertain            []NATRef               // NAT rules that may have matched
	skipped              []NATRef               // disabled NAT rules that would have matched
	decided              bool
	uncertainDestination bool // a possible DNAT can change the egress
}

// originalDst returns the pre-NAT destinations of the translated part dst.
// One-to-one mappings narrow exactly; many-to-one translations keep every
// original destination.
func (pc natPiece) originalDst(dst traffic.AddressSet) traffic.AddressSet {
	switch {
	case pc.mapped != nil:
		return pc.mapped.ToMapped(dst)
	case pc.dstHit == nil:
		return dst
	default:
		return pc.original.Dst
	}
}

// natEntry is one position of a NAT rule list.
type natEntry struct {
	rule     *firemon.NATRule
	static   *firemon.StaticMapping
	inbound  bool // static mapping applied to the destination
	priority int
}

func (n natEntry) ref() NATRef { return NATRef{Rule: n.rule, Static: n.static} }

// preEntries lists the NAT entries applied before routing: on single-order
// vendors every rule and both directions of every static mapping, by
// precedence; otherwise the destination-deciding rules and the inbound
// static mappings, statics first when the vendor says so.
func (e *Engine) preEntries() []natEntry {
	sem := e.fw.Semantics()
	var dyn, static []natEntry
	for _, n := range e.fw.NATRules() {
		if sem.NATOrder == firemon.NATOrderSingle || n.Translates(firemon.NATKindDestination) {
			dyn = append(dyn, natEntry{rule: n, priority: n.Spec().Precedence})
		}
	}
	for _, m := range e.fw.StaticMappings() {
		static = append(static, natEntry{static: m, inbound: true, priority: m.Spec().Precedence})
		if sem.NATOrder == firemon.NATOrderSingle && !m.Spec().InboundOnly {
			static = append(static, natEntry{static: m, priority: m.Spec().Precedence})
		}
	}
	if sem.NATOrder == firemon.NATOrderSingle {
		all := slices.Concat(dyn, static)
		slices.SortStableFunc(all, func(a, b natEntry) int { return cmp.Compare(a.priority, b.priority) })
		return all
	}
	if sem.StaticNATFirst {
		return slices.Concat(static, dyn)
	}
	return slices.Concat(dyn, static)
}

// translate applies the pre-routing NAT entries to base, first match per
// packet, and returns the resulting pieces.
func (e *search) translate(ctx context.Context, base traffic.Space, in hop, table *firemon.RoutingTable, req Request, unknownDst bool) []natPiece {
	work := []natPiece{{original: base, translated: base}}
	for _, en := range e.pre {
		if ctx.Err() != nil || e.tooMany(len(work)) || !TakeWork(ctx, len(work)) {
			return nil
		}
		var next []natPiece
		for _, pc := range work {
			if pc.decided {
				next = append(next, pc)
				continue
			}
			next = append(next, e.matchEntry(en, pc, in, table, req, unknownDst)...)
			if e.tooMany(len(next)) {
				return nil
			}
		}
		work = next
	}
	return work
}

// matchEntry splits an undecided piece by one entry: matched parts are
// translated and decided, possibly matched parts carry the entry as
// uncertain, and the rest stays undecided.
func (e *Engine) matchEntry(en natEntry, pc natPiece, in hop, table *firemon.RoutingTable, req Request, unknownDst bool) []natPiece {
	if en.rule != nil && en.rule.Spec().Disabled && en.rule.AppliesFromIgnoringState(in.zone) && pc.original.Overlaps(en.rule.Match()) {
		pc.skipped = append(slices.Clip(pc.skipped), en.ref())
	}
	hit, maybe, miss := e.classify(en, pc.original, in, table, req)
	if unknownDst {
		hit, maybe, miss = unresolvedNAT(pc.original, hit, maybe, miss)
	}
	var out []natPiece
	for _, s := range hit {
		out = append(out, e.applyEntry(en, s, pc))
	}
	for _, s := range maybe {
		p := pc
		p.original, p.translated = s, s
		out = append(out, p.withUncertain(en))
	}
	for _, s := range miss {
		p := pc
		p.original, p.translated = s, s
		out = append(out, p)
	}
	return out
}

// withUncertain retains which side of a bidirectional mapping this entry
// could rewrite, even when its address selector could not be resolved.
func (pc natPiece) withUncertain(en natEntry) natPiece {
	pc.uncertain = append(slices.Clip(pc.uncertain), en.ref())
	pc.uncertainDestination = pc.uncertainDestination || en.inbound || en.rule != nil && en.rule.Translates(firemon.NATKindDestination)
	return pc
}

// An unresolved name is one unknown destination. Matching only some
// possible answers leaves the NAT rule uncertain for those sources and
// services, regardless of which address the name eventually resolves to.
func unresolvedNAT(base traffic.Space, hit, maybe, miss []traffic.Space) ([]traffic.Space, []traffic.Space, []traffic.Space) {
	partial := func(s traffic.Space) bool { return !s.Dst.Equal(base.Dst) }
	if !slices.ContainsFunc(hit, partial) && !slices.ContainsFunc(maybe, partial) {
		return hit, maybe, miss
	}
	var certain, possible traffic.Region
	for _, s := range hit {
		if partial(s) {
			s.Dst = base.Dst
			possible = possible.Add(s)
		} else {
			certain = certain.Add(s)
		}
	}
	for _, s := range maybe {
		s.Dst = base.Dst
		possible = possible.Add(s)
	}
	rest := traffic.NewRegion(base).SubtractRegion(certain).SubtractRegion(possible)
	return certain.Spaces(), possible.SubtractRegion(certain).Spaces(), rest.Spaces()
}

// An address-specific post-routing source translation is also uncertain
// when the destination name has no answer and DNAT has not settled it.
func (p *Path) checkDomainSourceNAT() {
	// A possible address-specific match can affect the name regardless of
	// its eventual address. Keep its exact source and transport bounds.
	for i, hit := range p.pendingSource {
		var possible traffic.Region
		for _, s := range hit.Space.Spaces() {
			s.Dst = p.Translated.Dst
			possible = possible.Add(s)
		}
		p.pendingSource[i].Space = possible
	}
	check := func(hit NATHit) {
		for _, s := range hit.Space.Spaces() {
			s.Dst = p.Translated.Dst
			if !hit.Space.ContainsSpace(s) {
				p.pendingSource = append(p.pendingSource, NATHit{Rule: hit.Rule, Static: hit.Static, Space: traffic.NewRegion(s)})
			}
		}
	}
	for _, h := range p.SourceNAT {
		check(h)
	}
	for _, h := range p.Exemptions {
		if h.Side == firemon.NATKindSource {
			check(h)
		}
	}
}

// classify partitions s into the packets the entry certainly matches, may
// match, and certainly does not match.
func (e *Engine) classify(en natEntry, s traffic.Space, in hop, table *firemon.RoutingTable, req Request) (hit, maybe, miss []traffic.Space) {
	var match, bound traffic.Space
	var from []string
	var undecidable bool
	if n := en.rule; n != nil {
		if !n.InVirtualRouter(in.vr) || n.Spec().Disabled {
			return nil, nil, []traffic.Space{s}
		}
		match, bound, from = n.Match(), n.Bound(), n.Spec().From
		undecidable = !n.Decidable()
	} else {
		m := en.static
		if m.Spec().Disabled || !m.InVirtualRouter(in.vr) {
			return nil, nil, []traffic.Space{s}
		}
		inside, mapped := m.MatchBounds()
		sem := e.fw.Semantics()
		match = traffic.Space{Src: sem.PolicyAddresses(inside), Dst: traffic.AnyAddress(), Service: traffic.AnyService()}
		from = m.Spec().From
		if en.inbound {
			match.Src, match.Dst, from = traffic.AnyAddress(), sem.PolicyAddresses(mapped), m.Spec().Zones
		}
		bound, undecidable = match, !m.Decidable()
	}
	fromYes, fromMaybe := zoneFits(from, in.zone)
	if !fromYes && !fromMaybe {
		return nil, nil, []traffic.Space{s}
	}
	miss = s.Subtract(bound)
	if undecidable || fromMaybe {
		c := s.Intersect(bound)
		if c.IsEmpty() {
			return nil, nil, miss
		}
		if en.static != nil {
			// A known disjoint egress still excludes the outbound mapping.
			h, m, x := e.toZoneCheck(en, c, table, req)
			return nil, append(h, m...), append(miss, x...)
		}
		return nil, []traffic.Space{c}, miss
	}
	miss = append(miss, s.Intersect(bound).Subtract(match)...)
	cand := s.Intersect(match)
	if cand.IsEmpty() {
		return nil, nil, miss
	}
	h, m, x := e.toZoneCheck(en, cand, table, req)
	return h, m, append(miss, x...)
}

// toZoneCheck splits matched packets by the zone and interface their
// original destination routes to, against the entry's To zones and egress.
func (e *Engine) toZoneCheck(en natEntry, cand traffic.Space, table *firemon.RoutingTable, req Request) (hit, maybe, miss []traffic.Space) {
	var to []string
	egress := ""
	switch {
	case en.rule != nil:
		to, egress = en.rule.Spec().To, en.rule.Spec().Egress
	case !en.inbound:
		to = en.static.Spec().Zones
	}
	if len(to) == 0 && egress == "" {
		return []traffic.Space{cand}, nil, nil
	}
	if out := req.natExit; out != nil {
		zones := zoneApplies(nil, to, "", out.zone)
		iface := e.egressFits(egress, *out)
		switch {
		case zones == appliesNo || iface == appliesNo:
			return nil, nil, []traffic.Space{cand}
		case zones == appliesMaybe || iface == appliesMaybe:
			return nil, []traffic.Space{cand}, nil
		default:
			return []traffic.Space{cand}, nil, nil
		}
	}
	// The security zone override describes the final path. NAT rule
	// selectors inspect the route to the original, untranslated address.
	exits, uncertain := e.route(table, cand.Dst)
	if req.ToZone != "" {
		if z, _ := e.fw.Zone(req.ToZone); z.Mode == firemon.ZoneModeLayer2 {
			exits, uncertain = e.egress(req, table, cand.Dst)
		} else if !uncertain.IsEmpty() && (en.rule == nil || !en.rule.Translates(firemon.NATKindDestination)) {
			// A source-only rule leaves the destination and its zone intact.
			bound, _ := e.egress(req, table, uncertain)
			exits, uncertain = append(exits, bound...), traffic.AddressSet{}
		}
	}
	var matching, nonmatching traffic.AddressSet
	for _, h := range exits {
		yes, unknown := zoneFits(to, h.zone)
		iface := e.egressFits(egress, h)
		switch {
		case !yes && !unknown, iface == appliesNo:
			nonmatching = nonmatching.Union(h.addrs)
		case unknown, iface == appliesMaybe:
			uncertain = uncertain.Union(h.addrs)
		default:
			matching = matching.Union(h.addrs)
		}
	}
	// Equal-cost routes or interfaces of a declared zone can carry the
	// same addresses. Only unanimous evidence establishes a match or miss.
	uncertain = uncertain.Union(matching.Intersect(nonmatching))
	part := func(dst traffic.AddressSet) []traffic.Space {
		if dst.IsEmpty() {
			return nil
		}
		s := cand
		s.Dst = dst
		return []traffic.Space{s}
	}
	return part(matching.Subtract(uncertain)), part(uncertain), part(nonmatching.Subtract(uncertain))
}

// A zone can exclude an interface-specific NAT rule even when it has
// several possible egress ports and the exact port is unknown.
func (e *Engine) egressFits(name string, out hop) applicability {
	if name == "" || out.iface == name {
		return appliesYes
	}
	if out.iface != "" {
		return appliesNo
	}
	if i, ok := e.fw.Interface(name); ok && (i.Management || i.Zone != "" && out.zone != "" && i.Zone != out.zone ||
		out.vr != "" && cmp.Or(i.VirtualRouter, e.fw.Semantics().DefaultVirtualRouter) != out.vr) {
		return appliesNo
	}
	return appliesMaybe
}

// applyEntry translates a matched piece and marks it decided.
func (e *Engine) applyEntry(en natEntry, s traffic.Space, pc natPiece) natPiece {
	out := pc
	out.original, out.translated, out.decided = s, s, true
	switch {
	case en.rule != nil:
		n := en.rule
		if n.Exempts() {
			out.exempt = n
			return out
		}
		if t := n.Translation(firemon.NATKindDestination); t.Mode != firemon.TranslationModeUnset && t.Mode != firemon.TranslationModeNone {
			d := n.Translated(firemon.NATKindDestination)
			out.mapped = n.OffsetMapping(firemon.NATKindDestination)
			if out.mapped != nil {
				d = out.mapped.ToReal(s.Dst)
				if d.IsEmpty() {
					return out.withUncertain(en)
				}
			}
			if !d.IsEmpty() {
				d = familyOf(d, s.Dst)
				if d.IsEmpty() {
					return out.withUncertain(en)
				}
				out.translated.Dst = d
			}
			if t.Port != 0 {
				out.translated.Service = s.Service.WithDestinationPort(t.Port)
			}
			out.dstHit = &NATHit{Rule: n, Side: firemon.NATKindDestination, Translated: out.translated.Dst, RuleNumber: n.RuleNumber(), Space: traffic.NewRegion(s)}
		}
		if t := n.Translation(firemon.NATKindSource); t.Mode != firemon.TranslationModeUnset && t.Mode != firemon.TranslationModeNone {
			out.srcHit = &NATHit{Rule: n, Side: firemon.NATKindSource, Translated: n.Translated(firemon.NATKindSource), RuleNumber: n.RuleNumber(), Space: traffic.NewRegion(s)}
		}
	case en.inbound:
		translated := en.static.ToReal(s.Dst)
		if translated.IsEmpty() {
			// A zero-extended IPv4 selector matched a literal IPv6 mapping.
			return out.withUncertain(en)
		}
		out.translated.Dst = translated
		out.mapped = en.static
		out.dstHit = &NATHit{Static: en.static, Side: firemon.NATKindDestination, Translated: out.translated.Dst, RuleNumber: en.static.RuleNumber(), Space: traffic.NewRegion(s)}
	default:
		translated := en.static.ToMapped(s.Src)
		if translated.IsEmpty() {
			return out.withUncertain(en)
		}
		out.srcHit = &NATHit{Static: en.static, Side: firemon.NATKindSource, Translated: translated, RuleNumber: en.static.RuleNumber(), Space: traffic.NewRegion(s)}
	}
	return out
}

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
	statics := func() {
		for _, m := range e.fw.StaticMappings() {
			if !more() {
				return
			}
			remaining = e.sourceStatic(p, m, remaining, s, in, out)
		}
	}
	if e.fw.Semantics().StaticNATFirst {
		statics()
	}
	for _, n := range e.fw.NATRulesFor(firemon.NATKindSource) {
		if !more() {
			return
		}
		remaining = e.sourceNATRule(p, n, remaining, in, out)
	}
	if !e.fw.Semantics().StaticNATFirst {
		statics()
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

func (h NATHit) offsetMapping() *firemon.StaticMapping {
	if h.Rule != nil {
		return h.Rule.OffsetMapping(h.Side)
	}
	return h.Static
}

// familyOf keeps the translated addresses of the families the sources
// use: an IPv4 packet is never translated to an interface's IPv6 address.
func familyOf(translated, src traffic.AddressSet) traffic.AddressSet {
	var keep traffic.AddressSet
	for _, fam := range []traffic.AddressSet{traffic.AnyIPv4(), traffic.AnyIPv6()} {
		if src.Overlaps(fam) {
			keep = keep.Union(fam)
		}
	}
	return translated.Intersect(keep)
}

func (e *Engine) interfaceAddresses(name string) traffic.AddressSet {
	ifc, _ := e.fw.Interface(name)
	return ifc.HostAddresses()
}
