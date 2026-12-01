package inventory

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// binding is one network bound to a zone of a cluster.
type binding struct {
	zone string
	set  traffic.AddressSet
	bits int
}

// buildBindings indexes the zone of every bound network per cluster,
// longest prefix first: the zone an address is in on that firewall.
func (inv *Inventory) buildBindings(protections []Protection, zones []ZoneBinding) (map[string][]binding, error) {
	out := map[string][]binding{}
	add := func(fw, zone string, nets, exclude []netip.Prefix) error {
		m := inv.memberNamed(fw)
		if m == nil {
			return fmt.Errorf("inventory: zone binding for unknown firewall %q", fw)
		}
		if zone == "" {
			return nil
		}
		excluded := traffic.NewAddressSet(exclude...)
		for _, n := range nets {
			b := binding{zone: zone, set: traffic.NewAddressSet(n).Subtract(excluded), bits: n.Bits()}
			if !slices.ContainsFunc(out[m.cluster], func(x binding) bool { return x.zone == b.zone && x.set.Equal(b.set) }) {
				out[m.cluster] = append(out[m.cluster], b)
			}
		}
		return nil
	}
	for _, p := range protections {
		if err := add(p.Firewall, p.Zone, p.Networks, p.Exclude); err != nil {
			return nil, err
		}
	}
	for _, z := range zones {
		if err := add(z.Firewall, z.Zone, z.Networks, z.Exclude); err != nil {
			return nil, err
		}
	}
	for c := range out {
		slices.SortStableFunc(out[c], func(a, b binding) int { return cmp.Compare(b.bits, a.bits) })
	}
	return out, nil
}

// zonePart is the part of an address set in one zone; zone is empty for
// addresses no binding covers.
type zonePart struct {
	zone string
	set  traffic.AddressSet
}

// zonesOf splits s by the zones a cluster binds its addresses to, longest
// prefix first; what no binding covers comes last with no zone.
func (inv *Inventory) zonesOf(cluster string, s traffic.AddressSet) []zonePart {
	var out []zonePart
	rest := s
	for _, b := range inv.bindings[cluster] {
		hit := rest.Intersect(b.set)
		if hit.IsEmpty() {
			continue
		}
		i := slices.IndexFunc(out, func(p zonePart) bool { return p.zone == b.zone })
		if i < 0 {
			out = append(out, zonePart{zone: b.zone, set: hit})
		} else {
			out[i].set = out[i].set.Union(hit)
		}
		rest = rest.Subtract(hit)
	}
	if !rest.IsEmpty() || len(out) == 0 {
		out = append(out, zonePart{set: rest})
	}
	return out
}

// boundParts checks inventory declarations against the independent data
// path. The path engine uses the device's routing context, NAT and policy
// routing. An explicit zone-pair query or a transparent zone has no such
// independent routing evidence.
func boundParts(m *member, p Part, req query.Request, ownership Ownership) ([]Part, []ZoneConflict, error) {
	layer3 := func(name string) bool {
		z, ok := m.fw.Zone(name)
		return ok && (z.Mode == firemon.ZoneModeLayer3 || z.Mode == firemon.ZoneModeUnset)
	}
	src, dst := layer3(p.FromZone), layer3(p.ToZone)
	space := p.space(req.Service)
	if ownership == OwnershipZones || !src && !dst || space.IsEmpty() {
		return []Part{p}, nil, nil
	}
	req = p.request(req)
	if src {
		req.FromZone = ""
	}
	if dst {
		req.ToZone = ""
	}
	// A binding can supply the only routed context present on a transparent
	// or partial backup. A missing table cannot contradict that declaration.
	vr := cmp.Or(req.VirtualRouter, m.fw.Semantics().DefaultVirtualRouter)
	if _, ok := m.fw.RoutingTable(vr); !ok {
		return []Part{p}, nil, nil
	}
	natural, err := m.engine.Query(req)
	if err != nil {
		return nil, nil, err
	}
	if natural.Incomplete {
		return []Part{p}, nil, nil
	}
	var conflicts []ZoneConflict
	if src {
		conflicts = append(conflicts, routeConflicts(m.fw, natural, p.FromZone, true)...)
	}
	if dst {
		conflicts = append(conflicts, routeConflicts(m.fw, natural, p.ToZone, false)...)
	}
	if len(conflicts) == 0 {
		return []Part{p}, nil, nil
	}
	left := traffic.NewRegion(space)
	for i := range conflicts {
		conflicts[i].Domain = p.domain()
		left = left.Subtract(conflicts[i].Space)
	}
	var clean []Part
	for _, s := range left.Spaces() {
		clean = append(clean, p.withSpace(s))
	}
	return clean, conflicts, nil
}

// routeConflicts keeps packets with one known forwarding outcome. An
// alternate exit into a different zone, an unresolved translation or a
// conditional policy route cannot establish a binding conflict.
func routeConflicts(fw *firemon.Firewall, result *query.Result, bound string, source bool) []ZoneConflict {
	type exit struct{ zone, iface, vr string }
	type branch struct {
		exit
		space traffic.Region
	}
	var branches []branch
	var unknown traffic.Region
	for _, path := range result.Paths {
		e := exit{path.To, path.Egress, path.EgressVirtualRouter}
		uncertain := len(path.NATUncertain) > 0 || len(path.Conditions) > 0
		if source {
			// A reverse default route cannot establish the ingress of a
			// protected network. A determined default egress can establish
			// where a destination is forwarded.
			e, uncertain = exit{path.From, path.Ingress, path.VirtualRouter}, path.IngressPrefixLen <= 0
		}
		if e.zone == "" || e.iface == "" || managementPort(fw, e.iface) || uncertain {
			unknown = unknown.Add(path.Original)
			continue
		}
		i := slices.IndexFunc(branches, func(b branch) bool { return b.exit == e })
		if i < 0 {
			branches = append(branches, branch{exit: e})
			i = len(branches) - 1
		}
		branches[i].space = branches[i].space.Add(path.Original)
	}
	if !source && !result.Unrouted.IsEmpty() {
		unknown = unknown.Add(traffic.Space{Src: result.Request.Src, Dst: result.Unrouted, Service: result.Request.Service})
	}
	var conflicts []ZoneConflict
	for _, b := range branches {
		if b.zone == bound {
			continue
		}
		known := b.space.SubtractRegion(unknown)
		for _, other := range branches {
			if other.zone != b.zone {
				known = known.SubtractRegion(other.space)
			}
		}
		for _, s := range known.Spaces() {
			conflicts = append(conflicts, ZoneConflict{Source: source, Space: s, BoundZone: bound, RouteZone: b.zone, Interface: b.iface, VirtualRouter: b.vr})
		}
	}
	return conflicts
}
