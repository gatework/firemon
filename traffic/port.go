package traffic

import (
	"math"
	"strconv"

	"github.com/gatework/netops/v2/set"
)

// PortRange is an inclusive range of 16-bit numbers: TCP, UDP and SCTP ports,
// or an ICMP type and code encoded as type<<8 | code.
type PortRange struct {
	Low  uint16 `json:"low"`
	High uint16 `json:"high"`
}

// AnyPort returns a new range covering every port number.
func AnyPort() PortRange { return PortRange{High: math.MaxUint16} }

// Port returns the single-port range p..p.
func Port(p uint16) PortRange { return PortRange{Low: p, High: p} }

// IsAny reports whether r covers every port.
func (r PortRange) IsAny() bool { return r == AnyPort() }

// String writes "80", "80-90" or "any".
func (r PortRange) String() string {
	switch {
	case r.IsAny():
		return "any"
	case r.Low == r.High:
		return strconv.Itoa(int(r.Low))
	default:
		return strconv.Itoa(int(r.Low)) + "-" + strconv.Itoa(int(r.High))
	}
}

// PortSet is an immutable set of 16-bit numbers. The zero value is empty.
type PortSet struct {
	s set.Set[uint16]
}

// NewPortSet returns the union of ranges. Reversed endpoints are swapped.
func NewPortSet(ranges ...PortRange) PortSet {
	var b set.Builder[uint16]
	for _, r := range ranges {
		b.Add(r.Low, r.High)
	}
	return PortSet{s: b.Build()}
}

// AllPorts returns the set of every port number.
func AllPorts() PortSet { return NewPortSet(AnyPort()) }

// Union returns the ports in p or o.
func (p PortSet) Union(o PortSet) PortSet { return PortSet{s: p.s.Union(o.s)} }

// Intersect returns the ports in both p and o.
func (p PortSet) Intersect(o PortSet) PortSet { return PortSet{s: p.s.Intersection(o.s)} }

// Subtract returns the ports in p that are not in o.
func (p PortSet) Subtract(o PortSet) PortSet { return PortSet{s: p.s.Difference(o.s)} }

// IsEmpty reports whether p holds no port.
func (p PortSet) IsEmpty() bool { return p.s.IsEmpty() }

// IsAll reports whether p holds every port.
func (p PortSet) IsAll() bool {
	return p.s.Len() == 1 && p.s.Contains(0) && p.s.Contains(math.MaxUint16)
}

// Equal reports whether p and o hold the same ports.
func (p PortSet) Equal(o PortSet) bool { return p.s.Equal(o.s) }

// Contains reports whether port is in p.
func (p PortSet) Contains(port uint16) bool { return p.s.Contains(port) }

// ContainsSet reports whether every port of o is in p.
func (p PortSet) ContainsSet(o PortSet) bool { return p.s.IsSuperset(o.s) }

// Ranges returns the disjoint ranges of p in ascending order.
func (p PortSet) Ranges() []PortRange {
	if p.IsEmpty() {
		return nil
	}
	out := make([]PortRange, 0, p.s.Len())
	for r := range p.s.All() {
		out = append(out, PortRange{Low: r.Min, High: r.Max})
	}
	return out
}

// String writes the ranges joined by commas, "any" or "none".
func (p PortSet) String() string {
	switch {
	case p.IsEmpty():
		return "none"
	case p.IsAll():
		return "any"
	default:
		return p.s.Compact()
	}
}
