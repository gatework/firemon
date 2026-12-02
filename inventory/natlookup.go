package inventory

import (
	"slices"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// NATLookup searches the evaluated member of a cluster in one routing context.
// The pre-NAT endpoints in scope are optional. An empty side keeps every
// matching endpoint in the configured rule.
func (inv *Inventory) NATLookup(cluster string, addr traffic.AddressSet, scope query.Request) []query.NATUse {
	m := inv.primary(cluster)
	if m == nil {
		return nil
	}
	ctx := m.context(scope.VirtualRouter)
	opts := query.NATLookupOptions{VirtualRouter: ctx.vr, Source: scope.Src, Destination: scope.Dst}
	if len(inv.bindings[ctx]) > 0 {
		opts.AddressZones = inv.natLookupZones(m, ctx, addr)
		opts.Bind = func(req query.Request) ([]query.Request, bool) {
			return inv.natRequests(m, ctx, req)
		}
	}
	return m.engine.NATLookupIn(addr, scope.Service, opts)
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

func (inv *Inventory) natRequests(m *member, ctx routingContext, req query.Request) ([]query.Request, bool) {
	src, dst := inv.zonesOf(ctx, req.Src), inv.zonesOf(ctx, req.Dst)
	if len(dst) > query.DefaultMaxPaths/len(src) {
		return nil, true
	}
	var out []query.Request
	var conflict bool
	for _, s := range src {
		for _, d := range dst {
			p := Part{Src: s.set, Dst: d.set, FromZone: s.zone, ToZone: d.zone, VirtualRouter: ctx.vr}
			clean, issues, err := inv.boundParts(m, p, req, OwnershipDeclared)
			conflict = conflict || len(issues) > 0 || err != nil
			for _, c := range clean {
				out = append(out, c.request(req))
			}
		}
	}
	return out, conflict
}
