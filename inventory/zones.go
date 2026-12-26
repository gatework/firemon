package inventory

import (
	"cmp"
	"context"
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

// LimitPeersTo restricts a protected binding to these peer networks, keeping
// any exclusions already configured on the binding.
func (z *ZoneBinding) LimitPeersTo(networks []netip.Prefix) {
	outside := traffic.AnyAddress().Subtract(traffic.NewAddressSet(networks...))
	z.ExcludePeers = append(z.ExcludePeers, outside.Prefixes()...)
}

type peerScope struct {
	routingContext
	zone string
}

// buildBindings indexes the zone of every bound network per cluster,
// longest prefix first: the zone an address is in on that firewall.
func (inv *Inventory) buildBindings(protections []Protection, zones []ZoneBinding) (map[routingContext][]binding, error) {
	out := map[routingContext][]binding{}
	add := func(fw, vr, zone string, nets, exclude []netip.Prefix) error {
		ctx, err := inv.contextOf(fw, vr)
		if err != nil {
			return err
		}
		if zone == "" {
			return nil
		}
		excluded := traffic.NewAddressSet(exclude...)
		for _, n := range nets {
			b := binding{zone: zone, set: traffic.NewAddressSet(n).Subtract(excluded), bits: n.Bits()}
			if !slices.ContainsFunc(out[ctx], func(x binding) bool { return x.zone == b.zone && x.bits == b.bits && x.set.Equal(b.set) }) {
				out[ctx] = append(out[ctx], b)
			}
		}
		return nil
	}
	for _, p := range protections {
		if err := add(p.Firewall, p.VirtualRouter, p.Zone, p.Networks, p.Exclude); err != nil {
			return nil, err
		}
	}
	externalExclusions := map[peerScope]traffic.AddressSet{}
	for _, z := range zones {
		if err := add(z.Firewall, z.VirtualRouter, z.Zone, z.Networks, z.Exclude); err != nil {
			return nil, err
		}
		if !z.Protected && len(z.Exclude) > 0 {
			ctx, err := inv.contextOf(z.Firewall, z.VirtualRouter)
			if err != nil {
				return nil, err
			}
			excluded := traffic.NewAddressSet(z.Networks...).Intersect(traffic.NewAddressSet(z.Exclude...))
			key := peerScope{ctx, z.ForProtectedZone}
			externalExclusions[key] = externalExclusions[key].Union(excluded)
		}
	}
	for c := range out {
		slices.SortStableFunc(out[c], func(a, b binding) int { return cmp.Or(cmp.Compare(b.bits, a.bits), cmp.Compare(a.zone, b.zone)) })
	}
	return out, inv.applyPeerExclusions(out, externalExclusions)
}

func (inv *Inventory) applyPeerExclusions(out map[routingContext][]binding, externalExclusions map[peerScope]traffic.AddressSet) error {
	// Keep an explicit exclusion distinct from an address with no inventory evidence.
	// A positive binding in the same context can still place the address in a zone.
	for key, excluded := range externalExclusions {
		if key.zone != "" && !slices.ContainsFunc(inv.claims, func(c claim) bool {
			return c.routingContext == key.routingContext && c.zone == key.zone && c.ownership == OwnershipDeclared
		}) {
			return fmt.Errorf("inventory: cluster %s VR %s has no protected zone %q", key.cluster, key.vr, key.zone)
		}
		for _, b := range out[key.routingContext] {
			excluded = excluded.Subtract(b.set)
		}
		externalExclusions[key] = excluded
	}
	for i := range inv.claims {
		c := &inv.claims[i]
		excluded := externalExclusions[peerScope{c.routingContext, ""}].Union(externalExclusions[peerScope{c.routingContext, c.zone}])
		if !excluded.IsEmpty() {
			c.peers = c.peers.Union(excluded)
			if c.ownership == OwnershipDerived {
				c.set = c.set.Subtract(excluded)
			}
		}
		if !c.peers.IsEmpty() && !slices.ContainsFunc(inv.peerSets, c.peers.Equal) {
			inv.peerSets = append(inv.peerSets, c.peers)
		}
	}
	return nil
}

// zonePart is the part of an address set in one zone; zone is empty for
// addresses no binding covers.
type zonePart struct {
	zone string
	set  traffic.AddressSet
}

// zonesOf splits s by the zones a cluster binds its addresses to, longest
// prefix first; what no binding covers comes last with no zone.
func (inv *Inventory) zonesOf(ctx routingContext, s traffic.AddressSet) []zonePart {
	var out []zonePart
	rest := s
	for _, b := range inv.bindings[ctx] {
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
func (inv *Inventory) boundParts(call context.Context, m *member, p Part, req query.Request, ownership Ownership) ([]Part, []ZoneConflict, error) {
	layer3 := func(name string) bool {
		z, ok := m.fw.Zone(name)
		return ok && (z.Mode == firemon.ZoneModeLayer3 || z.Mode == firemon.ZoneModeUnset)
	}
	req = p.request(req)
	space := p.zoneGap(m.cluster, req.Service).Traffic
	ctx := m.context(req.VirtualRouter)
	conflicts := inv.declarationConflicts(m, p, req, ownership, space)
	if iface, ok := m.fw.Interface(p.IngressInterface); ok && p.FromZone != "" && p.FromZone != iface.Zone {
		conflicts = append(conflicts, ZoneConflict{Source: true, Space: space, Domain: p.domain(), VirtualRouter: ctx.vr,
			BoundZone: p.FromZone, RouteZone: iface.Zone, Interface: iface.Name})
		return nil, conflicts, nil
	}
	src, dst := layer3(p.FromZone), layer3(p.ToZone)
	if _, ok := m.fw.RoutingTable(ctx.vr); ok && ownership != OwnershipZones && (src || dst) && !space.IsEmpty() {
		if src {
			req.FromZone = ""
		}
		if dst {
			req.ToZone = ""
		}
		natural, err := m.engine.QueryContext(call, req)
		if err != nil {
			return nil, nil, err
		}
		if !natural.Incomplete {
			if src {
				conflicts = append(conflicts, routeConflicts(m.fw, natural, p.FromZone, true)...)
			}
			if dst {
				conflicts = append(conflicts, routeConflicts(m.fw, natural, p.ToZone, false)...)
			}
		}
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

func (inv *Inventory) declarationConflicts(m *member, p Part, req query.Request, ownership Ownership, space traffic.Space) []ZoneConflict {
	ctx := m.context(req.VirtualRouter)
	var conflicts []ZoneConflict
	for _, source := range []bool{true, false} {
		name, otherVR, addresses := req.ToZone, p.toOtherVR, space.Dst
		if source {
			name, otherVR, addresses = req.FromZone, p.fromOtherVR, space.Src
		}
		issue := ZoneConflict{Domain: p.domain(), Source: source, Space: space, VirtualRouter: ctx.vr, BoundZone: name}
		if _, ok := m.fw.Zone(name); name != "" && !ok {
			issue.UnknownZone = true
			conflicts = append(conflicts, issue)
		}
		if otherVR != "" {
			issue.OtherVirtualRouter = otherVR
			conflicts = append(conflicts, issue)
		}
		if ownership != OwnershipZones && !addresses.IsEmpty() {
			conflicts = append(conflicts, inv.bindingConflicts(ctx, issue, addresses)...)
		}
	}
	return conflicts
}

// bindingConflicts checks only equal-rank intersections. A more specific
// binding has already claimed its packets before the next rank is examined.
func (inv *Inventory) bindingConflicts(ctx routingContext, base ZoneConflict, addresses traffic.AddressSet) []ZoneConflict {
	var out []ZoneConflict
	bindings := inv.bindings[ctx]
	for i := 0; i < len(bindings) && !addresses.IsEmpty(); {
		j := i
		var taken traffic.AddressSet
		for ; j < len(bindings) && bindings[i].bits == bindings[j].bits; j++ {
			b := bindings[j]
			hit := addresses.Intersect(b.set)
			if hit.IsEmpty() {
				continue
			}
			for _, other := range bindings[i:j] {
				overlap := hit.Intersect(other.set)
				if other.zone == b.zone || overlap.IsEmpty() {
					continue
				}
				conflict := base
				conflict.BoundZone, conflict.OtherBoundZone = other.zone, b.zone
				if base.Source {
					conflict.Space.Src = overlap
				} else {
					conflict.Space.Dst = overlap
				}
				out = append(out, conflict)
			}
			taken = taken.Union(hit)
		}
		addresses, i = addresses.Subtract(taken), j
	}
	return out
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

// BridgePolicyChecks evaluates declared layer-2 exits for a named destination
// whose actual zone is unknown. These alternatives never enter the traced path.
func (inv *Inventory) BridgePolicyChecks(g ZoneGap, req query.Request) ([]Crossing, error) {
	return inv.BridgePolicyChecksContext(context.Background(), g, req)
}

// BridgePolicyChecksContext evaluates alternatives with cancellation.
func (inv *Inventory) BridgePolicyChecksContext(call context.Context, g ZoneGap, req query.Request) ([]Crossing, error) {
	if req.At.IsZero() {
		req.At = inv.now()
	}
	m := inv.primary(g.Cluster)
	if m == nil || g.Domain == "" || g.FromZone == "" || g.ToZone != "" || !halfBridged(m.fw, g.FromZone, g.ToZone) {
		return nil, nil
	}
	ctx := m.context(g.VirtualRouter)
	var family traffic.AddressSet
	for _, ips := range []traffic.AddressSet{traffic.AnyIPv4(), traffic.AnyIPv6()} {
		if g.Traffic.Src.Overlaps(ips) {
			family = family.Union(ips.Intersect(g.Traffic.Dst))
		}
	}
	var checks []Crossing
	for _, exit := range inv.zonesOf(ctx, family) {
		z, ok := m.fw.Zone(exit.zone)
		if !ok || z.Mode != firemon.ZoneModeLayer2 || exit.zone == g.FromZone {
			continue
		}
		part := Part{
			Src: g.Traffic.Src, DstDomains: []string{g.Domain}, Service: g.Traffic.Service,
			Applications: g.Applications, ApplicationMember: g.ApplicationMember, VirtualRouter: ctx.vr,
			IngressInterface: g.IngressInterface, FromZone: g.FromZone, ToZone: exit.zone,
		}
		c := Crossing{Cluster: g.Cluster, ClusterID: m.clusterID, Firewall: m.name, Devices: inv.Devices(g.Cluster), Members: inv.clusterMembers(g.Cluster), Parts: []Part{part}}
		if err := c.evaluatePart(call, m, part, req); err != nil {
			return nil, err
		}
		checks = append(checks, c)
	}
	return checks, nil
}
