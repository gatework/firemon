package query

import (
	"iter"
	"slices"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// Translation is one part of a path whose addresses or ports NAT changes.
type Translation struct {
	Original          traffic.Space
	Translated        traffic.Space
	source            *firemon.StaticMapping
	target            *firemon.StaticMapping
	dynamicSourcePort bool
}

// PolicyPart projects original packets onto the addresses and services
// the device's security rules inspect on this path.
func (p *Path) PolicyPart(s traffic.Space) traffic.Space {
	return p.policyTranslation().Forward(s)
}

// OriginalPart returns the original packets that could reach the given
// policy space. A non-static mapping may return overlapping preimages.
func (p *Path) OriginalPart(s traffic.Space) traffic.Space {
	return p.policyTranslation().Before(s)
}

func (p *Path) policyTranslation() Translation {
	t := Translation{Original: p.Original, Translated: p.Policy}
	if p.DestinationNAT != nil && !p.Policy.Dst.Equal(p.Original.Dst) {
		t.target = p.DestinationNAT.offsetMapping()
	}
	return t
}

func (p *Path) destinationTranslation() Translation {
	t := Translation{Original: p.Original, Translated: p.Translated}
	if p.DestinationNAT != nil {
		t.target = p.DestinationNAT.offsetMapping()
	}
	return t
}

// Forward maps only the requested part of this translation. Pool addresses
// are possible results; a static mapping preserves the host offset.
func (t Translation) Forward(s traffic.Space) traffic.Space {
	return t.project(s, false)
}

// Before returns this translation's original packets that could produce s.
func (t Translation) Before(s traffic.Space) traffic.Space {
	t.Original, t.Translated = t.Translated, t.Original
	return t.project(s, true)
}

func (t Translation) project(s traffic.Space, reverse bool) traffic.Space {
	s = t.Original.Intersect(s)
	if s.IsEmpty() {
		return traffic.Space{}
	}
	if t.source != nil {
		if reverse {
			s.Src = t.source.ToReal(s.Src)
		} else {
			s.Src = t.source.ToMapped(s.Src)
		}
	} else if !t.Original.Src.Equal(t.Translated.Src) {
		s.Src = t.Translated.Src
	}
	if t.target != nil {
		if reverse {
			s.Dst = t.target.ToMapped(s.Dst)
		} else {
			s.Dst = t.target.ToReal(s.Dst)
		}
	} else if !t.Original.Dst.Equal(t.Translated.Dst) {
		s.Dst = t.Translated.Dst
	}
	from, to := t.Original.Service, t.Translated.Service
	if t.dynamicSourcePort {
		s.Service = s.Service.WithAnySourcePort()
		from, to = from.WithAnySourcePort(), to.WithAnySourcePort()
	}
	if !from.Equal(to) {
		s.Service = rewriteDestinationPorts(s.Service, to)
	}
	if t.dynamicSourcePort {
		// Reverse projection recovers the original source-port restrictions.
		s.Service = s.Service.Intersect(t.Translated.Service)
	}
	return s
}

// A destination port rewrite retains the transport protocol and source port.
func rewriteDestinationPorts(part, target traffic.ServiceSet) traffic.ServiceSet {
	var possible traffic.ServiceSet
	for r := range part.All() {
		for i := int(r.ProtocolLow); i <= int(r.ProtocolHigh); i++ {
			proto := traffic.Protocol(i)
			dst := r.Dst
			if proto.HasPorts() {
				dst = traffic.AnyPort()
			}
			possible = possible.Union(traffic.NewService(proto, r.Src, dst))
		}
	}
	return target.Intersect(possible)
}

// sourceTranslation composes the destination rewrite with the source NAT
// decision on this subset of the post-DNAT traffic.
func (t Translation) sourceTranslation(piece traffic.Space, hit *NATHit) Translation {
	before, after := t.Original, t.Translated
	t.Original, t.Translated = piece, piece
	if t.target != nil {
		t.Original.Dst = t.target.ToMapped(piece.Dst)
	} else if !after.Dst.Equal(before.Dst) {
		t.Original.Dst = before.Dst
	}
	if !after.Service.Equal(before.Service) {
		t.Original.Service = rewriteDestinationPorts(piece.Service, before.Service)
	}
	if hit == nil {
		return t
	}
	t.source, t.Translated.Src = hit.offsetMapping(), hit.Translated
	if t.source != nil {
		t.Translated.Src = t.source.ToMapped(piece.Src)
	}
	if hit.Rule != nil && hit.Rule.Translation(firemon.NATKindSource).PortTranslation {
		t.dynamicSourcePort = true
		t.Translated.Service = piece.Service.WithAnySourcePort()
	}
	return t
}

// Translations returns the disjoint original packet spaces rewritten by
// this path. On a settled path, packets outside those spaces leave unchanged.
// An uncertain path has no proven outgoing tuple and returns no translations.
func (p *Path) Translations() []Translation {
	if len(p.NATUncertain) != 0 {
		return nil
	}
	after := p.Translated
	if after.IsEmpty() {
		after = p.Original
	}
	base := Translation{Original: p.Original, Translated: after}
	if p.DestinationNAT != nil {
		base.target = p.DestinationNAT.offsetMapping()
	}
	if len(p.SourceNAT) == 0 {
		if !after.Equal(p.Original) {
			return []Translation{base}
		}
		return nil
	}
	remaining := traffic.NewRegion(after)
	var changes []Translation
	add := func(piece traffic.Space, hit *NATHit) {
		t := base.sourceTranslation(piece, hit)
		if !t.Translated.IsEmpty() && (t.dynamicSourcePort || !t.Original.Equal(t.Translated)) {
			changes = append(changes, t)
		}
	}
	for _, hit := range p.SourceNAT {
		covered := hit.Space
		if covered.IsEmpty() || p.DestinationNAT != nil && hit.Rule != nil && hit.Rule == p.DestinationNAT.Rule {
			// A single pre-routing rule rewrites both ends of its path.
			covered = traffic.NewRegion(after)
		}
		for _, box := range covered.Intersect(after).Spaces() {
			for _, piece := range remaining.Intersect(box).Spaces() {
				add(piece, &hit)
			}
			remaining = remaining.Subtract(box)
		}
	}
	for _, piece := range remaining.Spaces() {
		add(piece, nil)
	}
	return changes
}

// sourceParts isolates packets whose source rewrite cannot be established.
// The normal case produces a single path with no additional allocation.
func (p *Path) sourceParts(stage firemon.AddressStage) iter.Seq[Path] {
	return func(yield func(Path) bool) {
		path := *p
		pending := path.pendingSource
		path.pendingSource = nil
		if len(pending) == 0 {
			yield(path)
			return
		}
		rest := traffic.NewRegion(path.Translated)
		for _, h := range pending {
			for _, box := range h.Space.Spaces() {
				for _, hit := range rest.Intersect(box).Spaces() {
					n := path.sourcePart(hit, stage)
					n.NATUncertain = append(slices.Clip(path.NATUncertain), NATRef{Rule: h.Rule, Static: h.Static})
					n.SourceNAT = nil
					n.Exemptions = slices.DeleteFunc(n.Exemptions, func(h NATHit) bool { return h.Side == firemon.NATKindSource })
					if !yield(n) {
						return
					}
				}
				rest = rest.Subtract(box)
			}
		}
		for _, known := range rest.Spaces() {
			if !yield(path.sourcePart(known, stage)) {
				return
			}
		}
	}
}

// sourcePart projects a post-DNAT packet slice back to the exact original
// endpoints and the policy view, keeping only evidence for this slice.
func (p *Path) sourcePart(part traffic.Space, stage firemon.AddressStage) Path {
	path := *p
	path.Original = p.destinationTranslation().Before(part)
	path.Translated, path.Policy = part, part
	if stage == firemon.AddressStageOriginal {
		path.Policy.Dst, path.Policy.Service = path.Original.Dst, path.Original.Service
	}
	if path.DestinationNAT != nil {
		hit := *path.DestinationNAT
		hit.Space, hit.Translated = traffic.NewRegion(path.Original), part.Dst
		path.DestinationNAT = &hit
	}
	exemptions := path.Exemptions
	path.Exemptions = nil
	for _, h := range exemptions {
		matched := part
		if h.Side == firemon.NATKindDestination {
			matched = path.Original
		}
		h.Space = h.Space.Intersect(matched)
		if !h.Space.IsEmpty() {
			path.Exemptions = append(path.Exemptions, h)
		}
	}
	hits := path.SourceNAT
	path.SourceNAT = nil
	for _, h := range hits {
		h.Space = h.Space.Intersect(part)
		if !h.Space.IsEmpty() {
			if h.Static != nil {
				h.Translated = h.Static.ToMapped(h.Space.Bounds().Src)
			}
			path.SourceNAT = append(path.SourceNAT, h)
		}
	}
	return path
}
