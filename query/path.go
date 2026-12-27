package query

import (
	"cmp"
	"context"
	"iter"
	"net/netip"
	"slices"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// hop is the part of an address set one interface reaches.
type hop struct {
	vr           string // routing context of the interface
	zone, iface  string
	routed       bool
	prefixLen    int // shortest route prefix reaching the addresses; -1 when unknown or given
	addrs        traffic.AddressSet
	nextHop      netip.Addr         // a policy-route next hop, when specified
	policyRoutes []*firemon.PBRRule // common to indistinguishable ingress interfaces
}

// discover splits req into paths: by address family, by the interface
// that routes back to the sources, by NAT, and by the egress interface of
// the (translated) destinations. It stops adding paths at the budget.
func (e *search) discover(ctx context.Context, req Request, table *firemon.RoutingTable) (paths []Path, unrouted traffic.AddressSet, incomplete bool) {
	unknownDst := e.domain != "" && !e.resolved && req.domainRoute.IsEmpty()
	for _, fam := range families(req) {
		if ctx.Err() != nil {
			return paths, unrouted, true
		}
		for _, in := range e.ingress(fam, table) {
			ps, lost, limited := e.pathsFromIngress(ctx, fam, in, e.tableOf(in.vr, table), unknownDst)
			paths, unrouted = append(paths, ps...), unrouted.Union(lost)
			if limited {
				return paths, unrouted, true
			}
		}
	}
	return paths, unrouted, false
}

// pathsFromIngress applies NAT and policy routing in the interface's
// routing context, then follows every physical exit of each piece.
func (e *search) pathsFromIngress(ctx context.Context, req Request, in hop, table *firemon.RoutingTable, unknownDst bool) (paths []Path, unrouted traffic.AddressSet, incomplete bool) {
	if ctx.Err() != nil {
		return nil, traffic.AddressSet{}, true
	}
	req.VirtualRouter = in.vr
	base := traffic.Space{Src: in.addrs, Dst: req.Dst, Service: req.Service}
	if unknownDst && req.ToZone == "" {
		base.Dst = defaultDestinations(table, base.Dst)
		if base.Dst.IsEmpty() {
			return nil, traffic.AddressSet{}, false
		}
	}
	for rt := range e.forwardNAT(ctx, base, in, table, req, unknownDst) {
		if ctx.Err() != nil || e.incomplete {
			return paths, unrouted, true
		}
		outs, lost := e.routedEgress(req, table, rt, unknownDst)
		if !lost.IsEmpty() {
			if !e.admit() || !TakeWork(ctx, 1) {
				return paths, unrouted, true
			}
			unrouted = unrouted.Union(e.recordDrop(in, rt, lost))
		}
		paths, incomplete = e.appendExits(ctx, paths, in, rt, outs, unknownDst)
		if incomplete {
			return paths, unrouted, true
		}

	}
	return paths, unrouted, false
}

func (e *search) appendExits(ctx context.Context, paths []Path, in hop, rt routed, outs []hop, unknownDst bool) ([]Path, bool) {
	for _, out := range outs {
		if !TakeWork(ctx, 1) {
			return paths, true
		}
		path := e.routedPath(ctx, in, out, rt)
		if unknownDst && rt.piece.dstHit == nil {
			path.checkDomainSourceNAT()
		}
		for part := range path.sourceParts(e.fw.Semantics().PolicyDestination) {
			if !e.admit() || !TakeWork(ctx, 1) {
				return paths, true
			}
			paths = append(paths, part)
		}
	}
	return paths, false
}

func (e *search) recordDrop(in hop, rt routed, lost traffic.AddressSet) traffic.AddressSet {
	d := Discard{
		PolicyRoute: rt.policy, Original: rt.piece.original, Translated: rt.piece.translated,
		Domain: e.domain, DomainResolved: e.resolved, Application: e.application, ApplicationMember: e.member,
		Ingress: in.iface, VirtualRouter: in.vr, Conditions: rt.conditions,
	}
	d.Translated.Dst = lost
	d.Original.Dst = rt.piece.originalDst(lost)
	if rt.action == firemon.PolicyRouteDiscard {
		e.discarded = append(e.discarded, d)
	}
	e.lost = append(e.lost, d)
	return d.Original.Dst
}

// A single NAT table uses the forwarding decision for the original packet.
// DNAT can then require a second route lookup for the translated destination.
// Separate NAT tables route the destination-translated packet before SNAT.
func (e *search) forwardNAT(ctx context.Context, base traffic.Space, in hop, table *firemon.RoutingTable, req Request, unknownDst bool) iter.Seq[routed] {
	if e.fw.Semantics().NATOrder == firemon.NATOrderSingle {
		return e.routeBeforeNAT(ctx, base, in, table, req, unknownDst)
	}
	return func(yield func(routed) bool) {
		for _, piece := range e.translate(ctx, base, in, table, req, unknownDst) {
			for _, rt := range e.policyRoute(ctx, piece, in) {
				if !yield(rt) {
					return
				}
			}
		}
	}
}

func (e *search) routeBeforeNAT(ctx context.Context, base traffic.Space, in hop, table *firemon.RoutingTable, req Request, unknownDst bool) iter.Seq[routed] {
	return func(yield func(routed) bool) {
		for _, route := range e.policyRoute(ctx, natPiece{original: base, translated: base}, in) {
			if route.action == firemon.PolicyRouteDiscard {
				if !yield(route) {
					return
				}
				continue
			}
			req.natExit = route.out
			for _, piece := range e.translate(ctx, route.piece.original, in, table, req, unknownDst) {
				rt := route
				rt.piece, rt.natExit = piece, route.out
				if piece.dstHit != nil && !piece.original.Dst.Equal(piece.translated.Dst) && (route.out == nil || route.out.iface != "") {
					rt.out = nil
				}
				if !yield(rt) {
					return
				}
			}
		}
	}
}

// families splits a request into its IPv4 and IPv6 parts. Traffic always
// keeps its family, so an IPv4 source never reaches an IPv6 destination.
func families(req Request) []Request {
	var out []Request
	for _, all := range []traffic.AddressSet{traffic.AnyIPv4(), traffic.AnyIPv6()} {
		f := req
		f.Src, f.Dst = req.Src.Intersect(all), req.Dst.Intersect(all)
		if !f.Src.IsEmpty() && !f.Dst.IsEmpty() {
			out = append(out, f)
		}
	}
	return out
}

func (e *Engine) tableOf(vr string, fallback *firemon.RoutingTable) *firemon.RoutingTable {
	if t, ok := e.fw.RoutingTable(vr); ok {
		return t
	}
	return fallback
}

func (e *Engine) path(ctx context.Context, in, out hop, pc natPiece) Path {
	translated := pc.translated
	translated.Dst = out.addrs
	original := pc.original
	original.Dst = pc.originalDst(out.addrs)
	policy := translated
	if e.fw.Semantics().PolicyDestination == firemon.AddressStageOriginal {
		policy.Dst, policy.Service = original.Dst, original.Service
	}
	p := Path{
		From: in.zone, To: out.zone, Ingress: in.iface, Egress: out.iface,
		VirtualRouter: in.vr, EgressVirtualRouter: out.vr,
		RoutedEgress:     out.routed,
		IngressPrefixLen: in.prefixLen, EgressPrefixLen: out.prefixLen,
		Original: original, Policy: policy, Translated: translated, NATUncertain: slices.Clone(pc.uncertain),
		NATSkipped: slices.Clone(pc.skipped),
	}
	if pc.exempt != nil {
		p.Exemptions = []NATHit{exemptHit(pc.exempt, traffic.NewRegion(original))}
	}
	if pc.dstHit != nil {
		hit := *pc.dstHit
		hit.Space, hit.Translated = traffic.NewRegion(original), translated.Dst
		p.DestinationNAT = &hit
	}
	if pc.srcHit != nil {
		hit := *pc.srcHit
		hit.Space = traffic.NewRegion(original)
		e.recordSourceNAT(&p, hit, original.Src, out.iface)
	}
	staticHit := e.fw.Semantics().StaticNATFirst && pc.dstHit != nil && pc.dstHit.Static != nil
	if pc.srcHit == nil && !staticHit && e.fw.Semantics().NATOrder != firemon.NATOrderSingle {
		e.sourceNAT(ctx, &p, translated, in, out)
	}
	return p
}

// routedEgress is the egress of a routed part: the policy route's, or the
// routing table's.
func (e *Engine) routedEgress(req Request, table *firemon.RoutingTable, rt routed, unknownDst bool) ([]hop, traffic.AddressSet) {
	if rt.action == firemon.PolicyRouteDiscard {
		return nil, rt.piece.translated.Dst
	}
	if rt.out == nil {
		if unknownDst && req.ToZone != "" && rt.piece.dstHit == nil {
			table = nil // no DNS answer selects an interface of the declared zone
		}
		outs, lost := e.egress(req, table, rt.piece.translated.Dst)
		if !lost.IsEmpty() && rt.piece.uncertainDestination {
			// An unresolved destination translation may select a different
			// route. Keep its evidence on the path with an unknown egress.
			outs = append(outs, hop{vr: req.VirtualRouter, prefixLen: -1, addrs: lost})
			return outs, traffic.AddressSet{}
		}
		return outs, lost
	}
	if rt.out.iface == "" {
		return nil, rt.piece.translated.Dst // next hop unreachable: dropped
	}
	h := *rt.out
	h.addrs = rt.piece.translated.Dst
	return []hop{h}, traffic.AddressSet{}
}

// routedPath builds the path of a routed part.
func (e *Engine) routedPath(ctx context.Context, in, out hop, rt routed) Path {
	p := e.path(ctx, in, out, rt.piece)
	p.Conditions = rt.conditions
	p.natExit = rt.natExit
	if rt.action == firemon.PolicyRouteBypass {
		p.BypassPolicyRoute = rt.policy
	} else {
		p.PolicyRoute = rt.policy
	}
	if rt.out != nil {
		p.RoutedEgress = true
		p.PolicyForwarded = true
		p.PolicyNextHop = rt.out.nextHop
	}
	return p
}

// ingress partitions the sources by the interface that routes back to them.
func (e *Engine) ingress(req Request, table *firemon.RoutingTable) []hop {
	if req.FromZone != "" {
		if req.IngressInterface != "" {
			return []hop{{vr: req.VirtualRouter, zone: req.FromZone, iface: req.IngressInterface, prefixLen: -1, addrs: req.Src}}
		}
		return e.zoneHops(table, req.VirtualRouter, req.FromZone, req.Src, true)
	}
	hops, lost := e.route(table, req.Src)
	if !lost.IsEmpty() {
		hops = append(hops, hop{vr: tableName(table), prefixLen: -1, addrs: lost}) // unknown zone
	}
	return hops
}

// egress partitions translated destinations by outgoing interface.
func (e *Engine) egress(req Request, table *firemon.RoutingTable, dst traffic.AddressSet) ([]hop, traffic.AddressSet) {
	if req.ToZone != "" {
		return e.zoneHops(table, req.VirtualRouter, req.ToZone, dst, false), traffic.AddressSet{}
	}
	return e.route(table, dst)
}

// zoneHops retains the physical interfaces a declared zone can use. A
// matching route selects an interface for its addresses. A reverse default
// route gives no ingress evidence. Where routing cannot place a part, each
// data-plane interface of the zone remains possible. Equivalent forwarding
// choices share a path with an unknown physical interface.
func (e *Engine) zoneHops(table *firemon.RoutingTable, vr, zone string, addrs traffic.AddressSet, ingress bool) []hop {
	vr = cmp.Or(tableName(table), vr, e.fw.Semantics().DefaultVirtualRouter)
	declared := hop{vr: vr, zone: zone, prefixLen: -1, addrs: addrs}
	var out []hop
	z, _ := e.fw.Zone(zone)
	if z.Mode != firemon.ZoneModeLayer2 {
		hops, _ := e.route(table, addrs)
		for _, h := range hops {
			if h.zone != zone || ingress && h.prefixLen <= 0 {
				continue
			}
			if i, ok := e.fw.Interface(h.iface); !ok || i.Management {
				continue
			}
			out = append(out, h)
			declared.addrs = declared.addrs.Subtract(h.addrs)
		}
	}
	if declared.addrs.IsEmpty() {
		return out
	}
	names := e.fw.ZoneInterfaces(zone, vr)
	if len(names) == 1 {
		declared.iface = names[0]
	}
	if !ingress || len(names) <= 1 {
		return append(out, declared)
	}
	// The ingress port selects its policy routes. Ports that use the
	// same ordered rules have identical forwarding for this zone and VR.
	var choices []hop
	for _, name := range names {
		rules := e.fw.PolicyRoutesFor(zone, name)
		i := slices.IndexFunc(choices, func(h hop) bool { return slices.Equal(h.policyRoutes, rules) })
		if i >= 0 {
			choices[i].iface = ""
			continue
		}
		declared.iface, declared.policyRoutes = name, rules
		choices = append(choices, declared)
	}
	return append(out, choices...)
}

// route looks dst up in table, following next-vr hops. Discarded and
// unrouted addresses are returned as lost.
func (e *Engine) route(table *firemon.RoutingTable, dst traffic.AddressSet) ([]hop, traffic.AddressSet) {
	if table == nil {
		return nil, dst
	}
	exits, lost := e.fw.Forward(table.Name(), dst)
	hops := make([]hop, 0, len(exits))
	for _, g := range exits {
		hops = append(hops, hop{vr: g.Route.VirtualRouter, zone: g.Zone, iface: g.Interface, prefixLen: g.Route.Destination.Bits(), addrs: g.Addresses, routed: !g.Connected})
	}
	return mergeHops(hops), lost
}

// mergeHops joins hops through the same interface. Default-route traffic
// stays separate because only a more specific reverse route supports ingress.
func mergeHops(hops []hop) []hop {
	var out []hop
	for _, h := range hops {
		i := slices.IndexFunc(out, func(o hop) bool {
			return o.iface == h.iface && o.zone == h.zone && o.vr == h.vr && o.routed == h.routed && (o.prefixLen == 0) == (h.prefixLen == 0)
		})
		if i < 0 {
			out = append(out, h)
			continue
		}
		out[i].addrs = out[i].addrs.Union(h.addrs)
		out[i].prefixLen = min(out[i].prefixLen, h.prefixLen)
	}
	return out
}

func tableName(t *firemon.RoutingTable) string {
	if t == nil {
		return ""
	}
	return t.Name()
}
