package oracle_test

import (
	"net/netip"
	"slices"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/internal/oracle"
	"github.com/gatework/firemon/traffic"
)

// boundaryPackets varies one dimension at a time. Sample both families,
// but only the first and last ranges and one additional zone pair per
// family. Large groups never create an address, service or zone product.
func boundaryPackets(r *firemon.SecurityRule, zones []string) []oracle.Packet {
	m, _ := r.Certain()
	if m.IsEmpty() {
		m = r.Bound()
	}
	pairs := zonePairs(r, zones)
	if m.IsEmpty() || len(pairs) == 0 {
		return nil
	}
	var out []oracle.Packet
	for _, family := range []traffic.AddressSet{traffic.AnyIPv4(), traffic.AnyIPv6()} {
		srcs, dsts := edges(m.Src.Intersect(family)), edges(m.Dst.Intersect(family))
		if len(srcs) == 0 || len(dsts) == 0 {
			continue
		}
		svcs := serviceEdges(familyService(m.Service, srcs[0].Is4()))
		if len(svcs) == 0 {
			continue
		}
		base := oracle.Packet{Src: srcs[0], Dst: dsts[0], Protocol: svcs[0].proto, SrcPort: svcs[0].src, DstPort: svcs[0].dst,
			From: pairs[0][0], To: pairs[0][1]}
		for _, pair := range pairs {
			p := base
			p.From, p.To = pair[0], pair[1]
			out = append(out, p)
		}
		for _, a := range srcs[1:] {
			p := base
			p.Src = a
			out = append(out, p)
		}
		for _, a := range dsts[1:] {
			p := base
			p.Dst = a
			out = append(out, p)
		}
		for _, s := range svcs[1:] {
			p := base
			p.Protocol, p.SrcPort, p.DstPort = s.proto, s.src, s.dst
			out = append(out, p)
		}
	}
	return out
}

// An intrazone rule needs an actual intersection. For an interzone rule,
// at least one of the extrema must differ if any distinct pair exists.
func zonePairs(r *firemon.SecurityRule, zones []string) [][2]string {
	from, to := r.Zones()
	if len(from) == 0 {
		from = zones
	}
	if len(to) == 0 {
		to = zones
	}
	if len(from) == 0 || len(to) == 0 {
		return nil
	}
	var pairs [][2]string
	if r.Scope() == firemon.ZoneScopeIntra {
		destinations := make(map[string]bool, len(to))
		for _, z := range to {
			destinations[z] = true
		}
		for _, z := range from {
			if destinations[z] {
				delete(destinations, z)
				pairs = append(pairs, [2]string{z, z})
				if len(pairs) == 2 {
					break
				}
			}
		}
		return pairs
	}
	a, b := from[0], to[0]
	x, y := otherZone(from), otherZone(to)
	options := [][2]string{{a, b}, {x, y}, {a, y}, {x, b}}
	if a == b && x == y {
		// Preserve both intra- and interzone samples on wildcard lists.
		options[1], options[3] = options[3], options[1]
	}
	for _, pair := range options {
		if r.Scope() == firemon.ZoneScopeInter && pair[0] == pair[1] || slices.Contains(pairs, pair) {
			continue
		}
		pairs = append(pairs, pair)
		if len(pairs) == 2 {
			break
		}
	}
	return pairs
}

func otherZone(zones []string) string {
	for _, z := range slices.Backward(zones) {
		if z != zones[0] {
			return z
		}
	}
	return zones[0]
}

func familyService(s traffic.ServiceSet, v4 bool) traffic.ServiceSet {
	if s.IsAny() {
		return s // serviceEdges samples TCP and UDP for unrestricted services
	}
	if v4 {
		return s.Subtract(traffic.ProtocolService(traffic.ProtocolICMPv6))
	}
	return s.Subtract(traffic.ProtocolService(traffic.ProtocolICMP))
}

// edges returns an inside address first, then the edges of the first and
// last ranges and their outside neighbours of the same family.
func edges(s traffic.AddressSet) []netip.Addr {
	rs := s.Ranges()
	if len(rs) == 0 {
		return nil
	}
	var out []netip.Addr
	for _, i := range []int{0, len(rs) - 1} {
		r := rs[i]
		for _, a := range []netip.Addr{r.From(), r.To(), r.From().Prev(), r.To().Next()} {
			if a.IsValid() && !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
	}
	return out
}

type svcPoint struct {
	proto    traffic.Protocol
	src, dst uint16
}

func serviceEdges(s traffic.ServiceSet) []svcPoint {
	if s.IsAny() {
		return []svcPoint{{traffic.ProtocolTCP, 0, 0}, {traffic.ProtocolTCP, 65535, 0}, {traffic.ProtocolTCP, 0, 65535}, {traffic.ProtocolUDP, 0, 53}}
	}
	var first, last traffic.ServiceRange
	seen := false
	for r := range s.All() {
		if !seen {
			first, seen = r, true
		}
		last = r
	}
	if !seen {
		return nil
	}
	var out []svcPoint
	add := func(p svcPoint) {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	for _, r := range []traffic.ServiceRange{first, last} {
		for _, proto := range []traffic.Protocol{r.ProtocolLow, r.ProtocolHigh} {
			add(svcPoint{proto, r.Src.Low, r.Dst.Low})
			if proto.HasPorts() {
				for _, src := range portEdges(r.Src) {
					add(svcPoint{proto, src, r.Dst.Low})
				}
			}
			if proto.HasPorts() || proto.IsICMP() {
				for _, dst := range portEdges(r.Dst) {
					add(svcPoint{proto, r.Src.Low, dst})
				}
			}
		}
	}
	return out
}

func portEdges(r traffic.PortRange) []uint16 {
	out := []uint16{r.High}
	if r.Low > 0 {
		out = append(out, r.Low-1)
	}
	if r.High < 65535 {
		out = append(out, r.High+1)
	}
	return out
}
