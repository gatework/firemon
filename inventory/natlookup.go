package inventory

import (
	"context"
	"slices"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func (inv *Inventory) lookupNAT(call context.Context, m *member, ctx routingContext, addr traffic.AddressSet, scope query.Request, placement natPlacement) ([]query.NATUse, error) {
	opts := query.NATLookupOptions{VirtualRouter: ctx.vr, Source: scope.Src, Destination: scope.Dst}
	if !placement.standalone {
		opts.Origins = placement.origins.at(ctx)
		opts.WildcardDestinations = placement.destinations.at(ctx)
	}
	if len(inv.bindings[ctx]) > 0 {
		opts.AddressZones = inv.natLookupZones(m, ctx, addr)
		opts.Bind = func(req query.Request) ([]query.Request, bool) {
			return inv.natRequests(call, m, ctx, req)
		}
	}
	return m.engine.At(scope.At).NATLookupInContext(call, addr, scope.Service, opts)
}

type natArrivals map[routingContext][]query.NATArrival

// An empty slice excludes this site. A nil option is reserved for standalone
// analysis, where the operator has already selected the device.
func (a natArrivals) at(ctx routingContext) []query.NATArrival {
	if arrivals := a[ctx]; arrivals != nil {
		return arrivals
	}
	return []query.NATArrival{}
}

type natPlacement struct {
	standalone            bool
	origins, destinations natArrivals
}

func (inv *Inventory) placeNAT(call context.Context, addr traffic.AddressSet, scope query.Request) (natPlacement, error) {
	if only := inv.solePolicyMember(); only != nil && !inv.declared(only.cluster) {
		return natPlacement{standalone: true}, nil
	}
	if scope.Service.IsEmpty() {
		scope.Service = traffic.AnyService()
	}
	scope.Strict = true
	placement := natPlacement{origins: natArrivals{}, destinations: natArrivals{}}
	from := scope
	from.Src = addr
	if !scope.Src.IsEmpty() {
		from.Src = from.Src.Intersect(scope.Src)
	}
	if from.Dst.IsEmpty() {
		from.Dst = traffic.AnyAddress()
	}
	if err := inv.natOrigins(call, from, placement.origins); err != nil {
		return placement, err
	}

	to := scope
	to.Dst = addr
	if !scope.Dst.IsEmpty() {
		to.Dst = to.Dst.Intersect(scope.Dst)
	}
	if to.Dst.IsEmpty() {
		return placement, nil
	}
	if !to.Src.IsEmpty() {
		// A named client may reach a wildcard DNAT or exemption on its own
		// egress firewall, even when no device owns the remote destination.
		if err := inv.natOrigins(call, to, placement.destinations); err != nil {
			return placement, err
		}
	} else {
		to.Src = traffic.AnyAddress()
	}
	peers, err := inv.peerParts(call, to.Src)
	if err != nil {
		return placement, err
	}
	for _, peer := range peers {
		owners, unowned := inv.natOwners(to.Dst, peer, to.VirtualRouter)
		for _, o := range owners {
			r := to
			r.Src, r.Dst = peer, o.set
			ctx := routingContext{o.cluster, o.vr}
			placement.destinations[ctx] = append(placement.destinations[ctx], query.NATArrival{Request: r, Ambiguous: o.ambiguous})
		}
		// A public subnet directly on a WAN interface can receive inbound
		// traffic without being declared as a protected internal network.
		inv.connectedNATDestinations(unowned, peer, to, placement.destinations)
	}
	return placement, nil
}

func (inv *Inventory) connectedNATDestinations(addr, peer traffic.AddressSet, req query.Request, dst natArrivals) {
	if addr.IsEmpty() {
		return
	}
	for _, name := range inv.Clusters() {
		m := inv.primary(name)
		for _, iface := range m.fw.Interfaces() {
			if iface.Management || req.VirtualRouter != "" && iface.VirtualRouter != req.VirtualRouter {
				continue
			}
			connected := traffic.NewAddressSet(iface.Addresses...).Intersect(addr)
			if !connected.IsEmpty() {
				r := req
				r.Src, r.Dst = peer, connected
				ctx := m.context(iface.VirtualRouter)
				dst[ctx] = append(dst[ctx], query.NATArrival{Request: r})
			}
		}
	}
}

type natOwner struct {
	owned
	ambiguous bool
}

func (inv *Inventory) natOwners(addr, peer traffic.AddressSet, vr string) ([]natOwner, traffic.AddressSet) {
	owners, unowned, ties := inv.selectOwners(addr, peer, func(c claim) bool { return vr == "" || c.vr == vr }, &Trace{})
	var out []natOwner
	for _, o := range owners {
		uncertain := o.set.Intersect(ties)
		if o.otherVR != "" {
			uncertain = o.set
		}
		if !uncertain.IsEmpty() {
			p := o
			p.set = uncertain
			out = append(out, natOwner{owned: p, ambiguous: true})
		}
		if o.set = o.set.Subtract(uncertain); !o.set.IsEmpty() {
			out = append(out, natOwner{owned: o})
		}
	}
	return out, unowned
}

// Only a physical next-hop handoff can extend source ownership to a transit firewall.
func (inv *Inventory) natOrigins(call context.Context, scope query.Request, origins natArrivals) error {
	if scope.Src.IsEmpty() {
		return nil
	}
	work := clusterAssignments{}
	parts, err := inv.peerParts(call, scope.Dst)
	if err != nil {
		return err
	}
	for _, peers := range parts {
		owners, _ := inv.natOwners(scope.Src, peers, scope.VirtualRouter)
		for _, o := range owners {
			p := Part{Src: o.set, Dst: peers, VirtualRouter: o.vr}
			if o.ownership == OwnershipDeclared {
				p.FromZone = o.zone
			}
			ctx := routingContext{o.cluster, o.vr}
			origins[ctx] = append(origins[ctx], query.NATArrival{Request: p.request(scope), Ambiguous: o.ambiguous})
			// A policy-only backup may describe its own conversion. Without
			// a forwarding table it cannot place a flow on another device.
			if _, routed := inv.Firewall(o.cluster).RoutingTable(o.vr); routed && !o.ambiguous {
				inv.assignPair(o.owned, owned{set: peers}, p, work.add)
			}
		}
	}
	if inv.solePolicyMember() != nil {
		return nil
	}
	var trace Trace
	for _, cluster := range sortedKeys(work) {
		c, err := inv.evaluate(call, cluster, work[cluster], scope)
		if err != nil {
			return err
		}
		trace.Crossings = append(trace.Crossings, c)
	}
	if err := inv.followPaths(call, &trace, work, scope); err != nil {
		return err
	}
	for _, c := range trace.Crossings {
		if c.ForwardingIssue != "" {
			continue
		}
		for _, p := range c.Parts {
			if p.IngressInterface != "" && p.Src.Overlaps(scope.Src) {
				ctx := routingContext{c.Cluster, p.VirtualRouter}
				origins[ctx] = append(origins[ctx], query.NATArrival{Request: p.request(scope)})
			}
		}
	}
	return nil
}

func (inv *Inventory) natLookupZones(m *member, ctx routingContext, addr traffic.AddressSet) []string {
	var zones []string
	// Wildcard entries use the bound zone first, then the forwarding table
	// for the portion left unbound. Conflicting declarations cannot exclude a rule.
	for _, p := range inv.zonesOf(ctx, addr) {
		if p.zone != "" {
			zones = append(zones, p.zone)
			z, ok := m.fw.Zone(p.zone)
			if !ok || z.Mode == firemon.ZoneModeLayer2 {
				continue
			}
			// An inconsistent routed binding must keep candidates in either zone
			// until boundParts compares the actual source and destination paths.
			exits, _ := m.fw.Forward(ctx.vr, p.set)
			for _, e := range exits {
				if e.Route.Destination.Bits() > 0 && !slices.Contains(zones, e.Zone) {
					zones = append(zones, e.Zone)
				}
			}
			continue
		}
		exits, remaining := m.fw.Forward(ctx.vr, p.set)
		for _, e := range exits {
			if !slices.Contains(zones, e.Zone) {
				zones = append(zones, e.Zone)
			}
		}
		if !remaining.IsEmpty() {
			zones = append(zones, "")
		}
	}
	for _, c := range inv.bindingConflicts(ctx, ZoneConflict{Source: true}, addr) {
		zones = append(zones, c.OtherBoundZone)
	}
	return zones
}

func (inv *Inventory) natRequests(call context.Context, m *member, ctx routingContext, req query.Request) ([]query.Request, bool) {
	src, dst := inv.zonesOf(ctx, req.Src), inv.zonesOf(ctx, req.Dst)
	if len(dst) > query.DefaultMaxPaths/len(src) {
		return nil, true
	}
	var out []query.Request
	var conflict bool
	for _, s := range src {
		for _, d := range dst {
			p := Part{Src: s.set, Dst: d.set, FromZone: s.zone, ToZone: d.zone, VirtualRouter: ctx.vr}
			clean, issues, err := inv.boundParts(call, m, p, req, OwnershipDeclared)
			conflict = conflict || len(issues) > 0 || err != nil
			for _, c := range clean {
				out = append(out, c.request(req))
			}
		}
	}
	return out, conflict
}
