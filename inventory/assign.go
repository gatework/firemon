package inventory

import (
	"context"
	"slices"

	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// assignment is the work of one cluster.
type assignment struct {
	ownership Ownership
	parts     []Part
	basis     []Basis
}

// Basis says why a request reaches a cluster: an end of it falls in
// networks the cluster owns.
type Basis struct {
	// Source is true for the source end, false for the destination.
	Source bool
	// VirtualRouter is the routing context the request was located in;
	// empty means the firewall's default.
	VirtualRouter string
	Addresses     traffic.AddressSet
	Zone          string
	// Networks are the owned networks the addresses fall in.
	Networks  []string
	Ownership Ownership
}

// basisOf is the basis an owned end gives its cluster.
func basisOf(o owned, source bool) Basis {
	return Basis{Source: source, VirtualRouter: o.vr, Addresses: o.set, Zone: o.zone, Networks: o.networks, Ownership: o.ownership}
}

// clusterAssignments holds each cluster's assignment.
type clusterAssignments map[string]*assignment

// add assigns a part to a cluster, keeping its strongest ownership and
// merging the bases by end and zone.
func (w clusterAssignments) add(cluster string, o Ownership, p Part, basis ...Basis) {
	a := w[cluster]
	if a == nil {
		a = &assignment{ownership: o}
		w[cluster] = a
	}
	a.ownership = min(a.ownership, o)
	a.parts = append(a.parts, p)
	for _, b := range basis {
		i := slices.IndexFunc(a.basis, func(x Basis) bool {
			return x.VirtualRouter == b.VirtualRouter && x.Source == b.Source && x.Zone == b.Zone && x.Ownership == b.Ownership
		})
		if i < 0 {
			a.basis = append(a.basis, b)
			continue
		}
		a.basis[i].Addresses = a.basis[i].Addresses.Union(b.Addresses)
		for _, n := range b.Networks {
			if !slices.Contains(a.basis[i].Networks, n) {
				a.basis[i].Networks = append(a.basis[i].Networks, n)
			}
		}
	}
}

// addUnselected records the exact packets needing a routing-context decision,
// alongside any independent policy evidence from the other endpoint.
func (w clusterAssignments) addUnselected(candidates []owned, p Part, source bool) {
	for _, o := range candidates {
		q := p
		if source {
			q.Src = o.set
		} else {
			q.Dst = o.set
		}
		b := basisOf(o, source)
		q.unselectedOwner = &b
		w.add(o.cluster, o.ownership, q)
	}
}

// assign splits req into parts per cluster.
func (inv *Inventory) assign(ctx context.Context, req query.Request, t *Trace) (map[string]*assignment, error) {
	work := clusterAssignments{}
	sources, err := inv.peerParts(ctx, req.Src)
	if err != nil {
		return nil, err
	}
	targets := slices.Clone(t.Domains)
	if !req.Dst.IsEmpty() {
		targets = append([]DomainTarget{{Addresses: req.Dst}}, targets...)
	}
	left := maxPlacementParts
	for _, target := range targets {
		destinations, err := inv.peerParts(ctx, target.Addresses)
		if err != nil {
			return nil, err
		}
		if len(destinations) > left/len(sources) || !query.TakeWork(ctx, len(destinations)*len(sources)) {
			return nil, errEvaluationLimit
		}
		left -= len(destinations) * len(sources)
		if req.MissingResolution(target.Name) {
			// Keep the target in Trace.Domains so unlocatedDomains records
			// the gap instead of inferring a path through the default route.
			continue
		}
		for _, src := range sources {
			for _, dst := range destinations {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				if err := inv.assignEndpoints(ctx, req, t, work, src, dst, target.Name); err != nil {
					return nil, err
				}
			}
		}
	}
	return work, nil
}

// Split mixed selectors at peer boundaries before comparing ownership on either end.
// An unresolved name keeps its empty address set and cannot establish an IP exclusion.
func (inv *Inventory) peerParts(ctx context.Context, addresses traffic.AddressSet) ([]traffic.AddressSet, error) {
	parts := []traffic.AddressSet{addresses}
	for _, peers := range inv.peerSets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for i, part := range parts {
			if peers.Overlaps(part) && !peers.ContainsSet(part) {
				if len(parts) == maxPlacementParts || !query.TakeWork(ctx, 1) {
					return nil, errEvaluationLimit
				}
				parts[i] = part.Intersect(peers)
				parts = append(parts, part.Subtract(peers))
			}
		}
	}
	return parts, nil
}

func (inv *Inventory) assignEndpoints(ctx context.Context, req query.Request, t *Trace, work clusterAssignments, src, dst traffic.AddressSet, domain string) error {
	srcParts, srcRest := inv.owners(src, dst, req.VirtualRouter, t)
	if !srcRest.IsEmpty() {
		srcParts = append(srcParts, inv.unclaimed(srcRest, dst, req.VirtualRouter))
	}
	dstParts, dstRest := inv.owners(dst, src, req.VirtualRouter, t)
	if !dstRest.IsEmpty() || dst.IsEmpty() && domain != "" {
		dstParts = append(dstParts, inv.unclaimed(dstRest, src, req.VirtualRouter))
	}
	if len(srcParts) > 0 && (len(dstParts) > maxPlacementParts/len(srcParts) || !query.TakeWork(ctx, len(srcParts)*len(dstParts))) {
		return errEvaluationLimit
	}
	inv.assignOwnedEndpoints(req, t, work, srcParts, dstParts, domain)
	return nil
}

func (inv *Inventory) assignOwnedEndpoints(req query.Request, t *Trace, work clusterAssignments, srcParts, dstParts []owned, domain string) {
	add := work.add
	for _, sp := range srcParts {
		for _, dp := range dstParts {
			p := Part{Src: sp.set, Dst: dp.set}
			if domain != "" {
				p.DstDomains = []string{domain}
			}
			work.addUnselected(sp.unselected, p, true)
			work.addUnselected(dp.unselected, p, false)
			if sp.cluster == "" && dp.cluster == "" {
				// Only packets with neither an owner nor routing-context evidence
				// on either end can be excluded. A symbolic domain has no IP yet.
				p.Src, p.Dst = sp.withoutCandidates(), dp.withoutCandidates()
				if p.Src.IsEmpty() || !dp.set.IsEmpty() && p.Dst.IsEmpty() {
					continue
				}
				if only := inv.solePolicyMember(); only != nil && req.FromZone != "" && req.ToZone != "" {
					zp := p
					zp.FromZone, zp.ToZone = req.FromZone, req.ToZone
					add(only.cluster, OwnershipZones, zp)
					continue
				}
				if _, single := p.Src.Single(); single && domain == "" && p.Src.Equal(p.Dst) {
					continue
				}
				t.Excluded.Src, t.Excluded.Dst = t.Excluded.Src.Union(p.Src), t.Excluded.Dst.Union(p.Dst)
				inv.bridgesMayCarry(t, p, req.Service)
				continue
			}
			inv.assignPair(sp, dp, p, add)
		}
	}
}

// assignPair assigns one source part and one destination part to the
// clusters that own them and to the transit clusters between. On each
// cluster an end's zone is the zone its addresses are bound to there,
// else the declared zone of its owner, else the firewall's routing
// decides; a layer-2 firewall without a binding for an end asks for one.
func (inv *Inventory) assignPair(sp, dp owned, p Part, add func(string, Ownership, Part, ...Basis)) {
	if sp.cluster != "" {
		p.VirtualRouter, p.fromOtherVR = sp.vr, sp.otherVR
		from := ""
		if sp.ownership == OwnershipDeclared {
			from = sp.zone
		}
		if dp.cluster == sp.cluster && dp.vr == sp.vr && dp.ownership == OwnershipDeclared {
			q := p
			q.FromZone, q.ToZone, q.toOtherVR = from, dp.zone, dp.otherVR
			add(sp.cluster, sp.ownership, q, basisOf(sp, true), basisOf(dp, false))
		} else {
			for _, z := range inv.zonesOf(routingContext{sp.cluster, sp.vr}, dp.set) {
				q := p
				q.Dst, q.FromZone, q.ToZone = z.set, from, z.zone
				add(sp.cluster, sp.ownership, q, basisOf(sp, true))
			}
		}
	}
	if dp.cluster != "" && dp.cluster != sp.cluster {
		to := ""
		if dp.ownership == OwnershipDeclared {
			to = dp.zone
		}
		for _, z := range inv.zonesOf(routingContext{dp.cluster, dp.vr}, sp.set) {
			q := p
			q.VirtualRouter, q.fromOtherVR, q.toOtherVR = dp.vr, "", dp.otherVR
			q.Src, q.FromZone, q.ToZone = z.set, z.zone, to
			add(dp.cluster, dp.ownership, q, basisOf(dp, false))
		}
	}
}
