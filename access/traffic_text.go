package access

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// describeAll merges the regions of each path and writes them, using the
// domain name on unresolved domain paths.
func describeAll(partsByPath []pathTraffic) string {
	var parts []string
	var plain []traffic.Space // the regions of several paths overlap
	for _, x := range partsByPath {
		if x.unresolvedDomain != "" {
			parts = append(parts, x.String())
			continue
		}
		plain = append(plain, x.region.Spaces()...)
	}
	if len(plain) > 0 {
		parts = append([]string{compactSpaces(plain)}, parts...)
	}
	return strings.Join(slices.Compact(parts), "; ")
}

// maxListedSpaces bounds the pieces a traffic description merges and lists.
const maxListedSpaces = 32

// compactSpaces writes the union of spaces that may overlap: one box when
// the box is exactly their union, which is the common case, without
// merging them first; the merged region otherwise.
func compactSpaces(spaces []traffic.Space) string {
	// Paths of several zone pairs often decide the very same space.
	seen := map[string]bool{}
	spaces = slices.DeleteFunc(slices.Clone(spaces), func(s traffic.Space) bool {
		key := s.String()
		if seen[key] {
			return true
		}
		seen[key] = true
		return false
	})
	box := bounds(spaces)
	if slices.ContainsFunc(spaces, func(s traffic.Space) bool { return s.ContainsSpace(box) }) {
		return box.String()
	}
	if len(spaces) > maxListedSpaces {
		// Thousands of pieces read as noise and cost quadratic time to
		// merge: say they lie within the box, which is exact, and how many.
		return "part of " + box.String() + " (" + strconv.Itoa(len(spaces)) + " pieces)"
	}
	rest := traffic.NewRegion(box)
	for _, s := range spaces {
		if rest = rest.Subtract(s); rest.IsEmpty() {
			return box.String()
		}
	}
	return traffic.NewRegion(spaces...).String()
}

// maxTrafficText bounds a traffic description: longer ones are written as
// the box holding them and how many pieces it has, as compactSpaces does
// for many pieces.
const maxTrafficText = 240

// boundedText writes spaces within maxTrafficText: longer descriptions
// are written as the hull of their addresses and ports with the number of
// pieces, which the CLI reads as "中的部分流量（共 N 段）".
func boundedText(spaces []traffic.Space) string {
	if len(spaces) > 4*maxListedSpaces {
		// Too many to list: their hull and count, without merging them.
		return hullOf(spaces)
	}
	text := compactSpaces(spaces)
	if len(text) <= maxTrafficText {
		return text
	}
	box := bounds(spaces)
	return "part of " + hullText(box.Src) + " -> " + hullText(box.Dst) + " " + serviceHull(box.Service) +
		" (" + strconv.Itoa(len(spaces)) + " pieces)"
}

// hullText writes the smallest address range holding s, per family.
func hullText(s traffic.AddressSet) string {
	if text := s.String(); len(text) <= maxTrafficText/4 {
		return text
	}
	var parts []string
	for _, fam := range []traffic.AddressSet{traffic.AnyIPv4(), traffic.AnyIPv6()} {
		rs := s.Intersect(fam).Ranges()
		if len(rs) == 0 {
			continue
		}
		parts = append(parts, rs[0].From().String()+"-"+rs[len(rs)-1].To().String())
	}
	return strings.Join(parts, ",")
}

// serviceHull writes, per protocol, the destination port range holding s.
func serviceHull(s traffic.ServiceSet) string {
	if text := s.String(); len(text) <= maxTrafficText/4 {
		return text
	}
	type span struct{ lo, hi uint16 }
	spans := map[traffic.Protocol]*span{}
	var order []traffic.Protocol
	for r := range s.All() {
		for p := int(r.ProtocolLow); p <= int(r.ProtocolHigh); p++ {
			proto := traffic.Protocol(p)
			sp, ok := spans[proto]
			if !ok {
				sp = &span{lo: r.Dst.Low, hi: r.Dst.High}
				spans[proto], order = sp, append(order, proto)
			}
			sp.lo, sp.hi = min(sp.lo, r.Dst.Low), max(sp.hi, r.Dst.High)
		}
	}
	if len(order) > 4 {
		return "any"
	}
	var parts []string
	for _, p := range order {
		parts = append(parts, traffic.PortService(p, traffic.PortRange{Low: spans[p].lo, High: spans[p].hi}).String())
	}
	return strings.Join(parts, ",")
}

// compact writes a region as one box when that box holds exactly the
// region, which is the common case after merging pieces.
func compact(r traffic.Region) string {
	b := r.Bounds()
	if traffic.NewRegion(b).SubtractRegion(r).IsEmpty() {
		return b.String()
	}
	return r.String()
}

// describe writes a decided region; on an unresolved domain path the
// destination is the domain name rather than the address share it stands for.
func describe(r traffic.Region, p query.Path) string {
	return trafficOnPath(r, p).String()
}

func (part pathTraffic) String() string {
	if part.unresolvedDomain == "" {
		return part.region.String()
	}
	parts := make([]string, 0, part.region.Len())
	for _, s := range part.region.Spaces() {
		parts = append(parts, s.Src.String()+" -> "+part.unresolvedDomain+" "+s.Service.String())
	}
	return strings.Join(parts, "; ")
}

// hullOf writes the smallest ranges holding spaces: per family the lowest
// and highest source and destination, per protocol the destination ports,
// and how many pieces they are.
func hullOf(spaces []traffic.Space) string {
	type span struct{ lo, hi netip.Addr }
	grow := func(m map[bool]*span, a traffic.AddressSet) {
		for _, r := range a.Ranges() {
			v4 := r.From().Is4()
			if sp, ok := m[v4]; !ok {
				m[v4] = &span{r.From(), r.To()}
			} else {
				if r.From().Less(sp.lo) {
					sp.lo = r.From()
				}
				if sp.hi.Less(r.To()) {
					sp.hi = r.To()
				}
			}
		}
	}
	src, dst := map[bool]*span{}, map[bool]*span{}
	var svc traffic.ServiceSet
	for _, s := range spaces {
		grow(src, s.Src)
		grow(dst, s.Dst)
		svc = svc.Union(s.Service)
	}
	text := func(m map[bool]*span) string {
		var parts []string
		for _, v4 := range []bool{true, false} {
			if sp, ok := m[v4]; ok {
				parts = append(parts, sp.lo.String()+"-"+sp.hi.String())
			}
		}
		return strings.Join(parts, ",")
	}
	return "part of " + text(src) + " -> " + text(dst) + " " + serviceHull(svc) + " (" + strconv.Itoa(len(spaces)) + " pieces)"
}
