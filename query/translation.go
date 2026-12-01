package query

import (
	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// Translation is one part of a path whose addresses or ports NAT changes.
type Translation struct {
	Original   traffic.Space
	Translated traffic.Space
	source     *firemon.StaticMapping
	target     *firemon.StaticMapping
}

// PolicyPart projects original packets onto the addresses and services
// the device's security rules inspect on this path.
func (p *Path) PolicyPart(s traffic.Space) traffic.Space {
	t := Translation{Original: p.Original, Translated: p.Policy}
	if p.DestinationNAT != nil && !p.Policy.Dst.Equal(p.Original.Dst) {
		t.target = p.DestinationNAT.Static
	}
	return t.Forward(s)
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
	if !t.Original.Service.Equal(t.Translated.Service) {
		s.Service = rewriteDestinationPorts(s.Service, t.Translated.Service)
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
				dst = traffic.AnyPort
			}
			possible = possible.Union(traffic.NewService(proto, r.Src, dst))
		}
	}
	return target.Intersect(possible)
}

// Translations returns the disjoint original packet spaces rewritten by
// this path. Packets outside those spaces leave unchanged.
func (p *Path) Translations() []Translation {
	after := p.Translated
	if after.IsEmpty() {
		after = p.Original
	}
	base := Translation{Original: p.Original, Translated: after}
	if p.DestinationNAT != nil {
		base.target = p.DestinationNAT.Static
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
		t := base
		t.Original, t.Translated = piece, piece
		if base.target != nil {
			t.Original.Dst = base.target.ToMapped(piece.Dst)
		} else if !after.Dst.Equal(p.Original.Dst) {
			t.Original.Dst = p.Original.Dst
		}
		if !after.Service.Equal(p.Original.Service) {
			t.Original.Service = rewriteDestinationPorts(piece.Service, p.Original.Service)
		}
		if hit != nil {
			t.source, t.Translated.Src = hit.Static, hit.Translated
			if hit.Static != nil {
				t.Translated.Src = hit.Static.ToMapped(piece.Src)
			}
		}
		if !t.Translated.IsEmpty() && !t.Original.Equal(t.Translated) {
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
