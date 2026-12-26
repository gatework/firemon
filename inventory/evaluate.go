package inventory

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// evaluate queries every part of one cluster on its primary member and
// keeps the paths that cross the firewall.
func (inv *Inventory) evaluate(ctx context.Context, cluster string, a *assignment, req query.Request) (Crossing, error) {
	m := inv.primary(cluster)
	c := Crossing{Cluster: cluster, ClusterID: m.clusterID, Firewall: m.name, Members: inv.clusterMembers(cluster), Devices: inv.Devices(cluster), Ownership: a.ownership, Parts: a.parts, Basis: a.basis}
	for _, p := range a.parts {
		if err := ctx.Err(); err != nil {
			return Crossing{}, err
		}
		if b := p.unselectedOwner; b != nil {
			c.ZoneConflicts = append(c.ZoneConflicts, ZoneConflict{Domain: p.domain(), Source: b.Source, Space: p.zoneGap(cluster, req.Service).Traffic,
				VirtualRouter: b.VirtualRouter, RouteZone: b.Zone, UnselectedVR: true})
			continue
		}
		clean, conflicts, err := inv.boundParts(ctx, m, p, req, a.ownership)
		if err != nil {
			return Crossing{}, fmt.Errorf("inventory: %s: %w", m.name, err)
		}
		c.ZoneConflicts = append(c.ZoneConflicts, conflicts...)
		for _, part := range clean {
			if err := c.evaluatePart(ctx, m, part, req); err != nil {
				return Crossing{}, fmt.Errorf("inventory: %s: %w", m.name, err)
			}
		}
	}
	c.Verdict = combine(c.Paths)
	switch {
	case c.Incomplete || c.CoverageGap != nil || len(c.ZoneConflicts) > 0 || c.ZonesNeeded && (c.Unplaced || req.Strict):
		c.Verdict = query.VerdictIndeterminate
	case !c.Unrouted.IsEmpty() && c.Verdict == query.VerdictAllowed:
		c.Verdict = query.VerdictPartial // the unrouted part is dropped
	case !c.Unrouted.IsEmpty() && c.Verdict == query.VerdictUnset:
		c.Verdict = query.VerdictDenied
	}
	return c, nil
}

func (p Part) domain() string {
	if len(p.DstDomains) == 1 {
		return p.DstDomains[0]
	}
	return ""
}

func (p Part) zoneGap(cluster string, service traffic.ServiceSet) ZoneGap {
	space := p.space(service)
	domain := p.domain()
	if domain != "" && space.Dst.IsEmpty() {
		space.Dst = traffic.AnyAddress()
	}
	return ZoneGap{
		Domain: domain, Cluster: cluster, Traffic: space, FromZone: p.FromZone, ToZone: p.ToZone,
		VirtualRouter: p.VirtualRouter, IngressInterface: p.IngressInterface,
		Applications: p.Applications, ApplicationMember: p.ApplicationMember,
	}
}

func (c *Crossing) evaluatePart(ctx context.Context, m *member, p Part, req query.Request) error {
	if gaps := m.fw.EvaluationGaps(); len(gaps) > 0 {
		c.CoverageGap = &CoverageGap{ClusterID: c.ClusterID, Member: c.Firewall, VirtualSystem: m.fw.VirtualSystem(),
			Reason: IncompleteConfiguration, Detail: gaps[0].Reason, Evidence: m.evidence}
		return nil
	}
	if p.memberConflict(m.fw) {
		c.Incomplete = true
		return nil
	}
	r := p.request(req)
	zone, _ := m.fw.Zone(p.FromZone)
	if p.FromZone != "" && p.FromZone == p.ToZone && r.IngressInterface == "" &&
		req.FromZone == "" && req.ToZone == "" && zone.Mode == firemon.ZoneModeLayer2 &&
		m.fw.ZoneInterfaceCount(p.FromZone) == 1 && !p.Dst.IsEmpty() {
		c.Inside = append(c.Inside, Inside{Cluster: c.Cluster, Zone: p.FromZone, Domain: p.domain(), Src: p.Src, Dst: p.Dst})
		return nil
	}
	if halfBridged(m.fw, r.FromZone, r.ToZone) {
		c.ZonesNeeded, c.Unplaced = true, true
		c.ZoneGaps = append(c.ZoneGaps, p.zoneGap(c.Cluster, r.Service))
		return nil
	}
	res, err := m.engine.QueryContext(ctx, r)
	if err != nil {
		return err
	}
	p.labelResult(res)
	c.Discarded = append(c.Discarded, res.Discarded...)
	// A directly located owner with no egress is just as decisive as a
	// downstream arrival without a route. Dropping that owner can leave
	// another firewall appearing to prove the whole path on its own.
	if !res.Unrouted.IsEmpty() && (p.IngressInterface != "" || !res.ZonesNeeded) {
		c.Unrouted = c.Unrouted.Union(res.Unrouted)
		if !res.Incomplete && !res.Unplaced {
			c.recordDrops(p, r, res)
		}
	}
	c.Incomplete = c.Incomplete || res.Incomplete || len(res.UnresolvedApplications) > 0
	c.ZonesNeeded = c.ZonesNeeded || res.ZonesNeeded
	c.Unplaced = c.Unplaced || res.Unplaced
	needsZone := res.ZonesNeeded && (res.Unplaced || r.Strict)
	if needsZone {
		c.ZoneGaps = append(c.ZoneGaps, p.zoneGap(c.Cluster, r.Service))
	}
	c.recordCrossings(m, p, req, r, res, needsZone)
	return nil
}

func (c *Crossing) recordCrossings(m *member, p Part, req, r query.Request, res *query.Result, needsZone bool) {
	var crossed []traffic.Space
	for _, path := range res.Paths {
		if crossesFirewall(path, req, r) {
			c.Paths = append(c.Paths, path)
			crossed = append(crossed, path.Original)
			c.Src, c.Dst = c.Src.Union(path.Original.Src), c.Dst.Union(path.Original.Dst)
		} else if onLink(m, p, path) {
			c.Inside = append(c.Inside, Inside{Cluster: c.Cluster, Zone: path.From, Domain: p.domain(),
				Src: path.Original.Src, Dst: path.Original.Dst, Service: path.Original.Service})
		}
	}
	if len(crossed) > 0 && !needsZone && !res.Incomplete {
		if p.domain() != "" || traffic.NewRegion(crossed...).ContainsSpace(r.Space()) {
			c.Crossed = append(c.Crossed, p)
		} else {
			for _, s := range traffic.NewRegion(crossed...).Spaces() {
				c.Crossed = append(c.Crossed, p.withSpace(s))
			}
		}
		c.Unrouted = c.Unrouted.Union(res.Unrouted)
	}
}

// recordDrops excludes packets which another possible forwarding branch
// can still carry. Keep them in Discarded as evidence, not as proven drops.
func (c *Crossing) recordDrops(p Part, req query.Request, res *query.Result) {
	if len(res.Paths) == 0 && len(res.Discarded) == 0 {
		c.Dropped = append(c.Dropped, p.withSpace(p.zoneGap(c.Cluster, req.Service).Traffic))
		return
	}
	for _, d := range res.Discarded {
		left := traffic.NewRegion(d.Original)
		for _, path := range res.Paths {
			if path.Domain == d.Domain && pathTarget(&path) == discardTarget(d) {
				s := path.Original
				if d.Domain != "" && !d.DomainResolved {
					s.Dst = d.Original.Dst
				}
				left = left.Subtract(s)
			}
		}
		drop := p
		if len(req.Applications) > 0 {
			discardTarget(d).pin(&drop)
		}
		for _, s := range left.Spaces() {
			c.Dropped = append(c.Dropped, drop.withSpace(s))
		}
	}
}

func onLink(m *member, p Part, path query.Path) bool {
	if p.domain() != "" || p.FromZone == "" || p.FromZone != p.ToZone ||
		path.Ingress == "" || path.Ingress != path.Egress || path.RoutedEgress ||
		path.Incomplete || len(path.NATUncertain) > 0 || path.NATChanges() {
		return false
	}
	port, ok := m.fw.Interface(path.Ingress)
	return ok && slices.ContainsFunc(port.Addresses, func(prefix netip.Prefix) bool {
		connected := traffic.NewAddressSet(prefix)
		return connected.ContainsSet(path.Original.Src) && connected.ContainsSet(path.Original.Dst)
	})
}

// crossesFirewall reports forwarding evidence or an explicitly requested zone
// pair. An inventory binding alone can place two endpoints on the same side.
func crossesFirewall(p query.Path, req, placed query.Request) bool {
	if req.FromZone != "" && req.ToZone != "" || placed.IngressInterface != "" {
		return true
	}
	if (placed.FromZone != "" || placed.ToZone != "") && p.From != p.To && p.From != "" && p.To != "" {
		return true
	}
	if p.Ingress == "" || p.Egress == "" {
		return false
	}
	sourcePlaced := p.IngressPrefixLen > 0 || placed.FromZone != ""
	return p.Ingress != p.Egress || p.VirtualRouter != p.EgressVirtualRouter ||
		sourcePlaced && (p.PolicyRoute != "" || p.NATChanges() || len(p.NATUncertain) > 0 || p.RoutedEgress)
}
