package design

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// publicAddress uses an assigned address, an unambiguous existing publication,
// or the only address already serving this complete client and service scope.
func (p *Planner) publicAddress(ctx context.Context, n natPlan, engine *query.Engine) (addr netip.Addr, reused bool, reason string) {
	in := n.intent.NAT
	if in.Address.IsValid() || in.Mode == NATModeSource {
		return in.Address, false, ""
	}
	candidates := p.publications(n)
	switch len(candidates) {
	case 0:
		return netip.Addr{}, false, "no public address given or in use for " + n.intent.Dst.String()
	case 1:
		return candidates[0], true, ""
	}

	if matched := p.currentPublication(ctx, n, engine, candidates); matched.IsValid() {
		return matched, true, ""
	}
	return netip.Addr{}, false, fmt.Sprintf("server %s has multiple public addresses %v", n.intent.Dst, candidates)
}

func (p *Planner) currentPublication(ctx context.Context, n natPlan, engine *query.Engine, candidates []netip.Addr) netip.Addr {
	var matched netip.Addr
	for _, candidate := range candidates {
		trial := n.withPublication(candidate)
		var reason string
		trial.paths, reason = natPaths(ctx, engine, trial.req)
		if reason != "" {
			return netip.Addr{} // an unobserved path cannot disambiguate the endpoint
		}
		out := p.currentNAT(ctx, p.fw, trial, n.req.At)
		if out.Status == NATStatusIndeterminate {
			return netip.Addr{}
		}
		if out.Status != NATStatusSatisfied {
			continue
		}
		if matched.IsValid() {
			return netip.Addr{}
		}
		matched = candidate
	}
	return matched
}

func (p *Planner) publications(n natPlan) []netip.Addr {
	found := make(map[netip.Addr]struct{})
	for _, r := range p.fw.NATRulesFor(firemon.NATKindDestination) {
		if r.Spec().Disabled || !r.Decidable() || !r.InVirtualRouter(n.req.VirtualRouter) || !r.Translated(firemon.NATKindDestination).Equal(n.intent.Dst) {
			continue
		}
		if a, ok := hostOf(r.Match().Dst); ok && sameNATFamily(r.Match().Dst, n.intent.Dst) {
			found[a] = struct{}{}
		}
	}
	for _, m := range p.fw.StaticMappings() {
		if m.Enabled() && m.InVirtualRouter(n.req.VirtualRouter) && m.Real().Equal(n.intent.Dst) {
			if a, ok := hostOf(m.Mapped()); ok && sameNATFamily(m.Mapped(), n.intent.Dst) {
				found[a] = struct{}{}
			}
		}
	}
	return slices.SortedFunc(maps.Keys(found), netip.Addr.Compare)
}

// egressPool finds the configured source address pools of this uplink. For
// an unassigned request only a unique address can be reused across policies.
func (p *Planner) egressPool(egress string, src traffic.AddressSet, vr string) traffic.AddressSet {
	if egress == "" {
		return traffic.AddressSet{}
	}
	family := traffic.AnyIPv4()
	if traffic.AnyIPv6().ContainsSet(src) {
		family = traffic.AnyIPv6()
	}
	var pool traffic.AddressSet
	for _, r := range p.fw.NATRulesFor(firemon.NATKindSource) {
		spec := r.Spec()
		if spec.Disabled || !r.Decidable() || !r.InVirtualRouter(vr) || spec.Egress != egress || spec.TranslatedSource.Mode != firemon.TranslationModeAddress {
			continue
		}
		pool = pool.Union(r.Translated(firemon.NATKindSource).Intersect(family))
	}
	return pool
}

// zoneOf returns the zone routing sends addresses to; empty when unknown.
func (p *Planner) zoneOf(s traffic.AddressSet, vr string) string {
	t, ok := p.fw.RoutingTable(cmp.Or(vr, p.fw.Semantics().DefaultVirtualRouter))
	if !ok {
		return ""
	}
	egress, _ := t.Lookup(s)
	for _, e := range egress {
		if e.Zone != "" {
			return e.Zone
		}
	}
	return ""
}

// publishedService is the service clients reach: the intent's service on
// the published port.
func publishedService(s traffic.ServiceSet, port uint16) (traffic.ServiceSet, error) {
	if port == 0 {
		return s, nil
	}
	if _, ok := singlePort(s); !ok {
		return traffic.ServiceSet{}, fmt.Errorf("%w: port translation needs one TCP or UDP port, not %s", errNATUnplanned, s)
	}
	for r := range s.All() {
		return traffic.NewService(r.ProtocolLow, r.Src, traffic.Port(port)), nil
	}
	return traffic.ServiceSet{}, nil
}

// singlePort returns the one destination port of a single-protocol
// service.
func singlePort(s traffic.ServiceSet) (uint16, bool) {
	var port uint16
	n := 0
	for r := range s.All() {
		n++
		if r.ProtocolLow != r.ProtocolHigh || !r.ProtocolLow.HasPorts() || r.Dst.Low != r.Dst.High {
			return 0, false
		}
		port = r.Dst.Low
	}
	return port, n == 1
}

func host(a netip.Addr) traffic.AddressSet {
	return traffic.NewAddressSet(netip.PrefixFrom(a, a.BitLen()))
}

func hostOf(s traffic.AddressSet) (netip.Addr, bool) {
	rs := s.Ranges()
	if len(rs) != 1 || rs[0].From() != rs[0].To() {
		return netip.Addr{}, false
	}
	return rs[0].From(), true
}

func singleHost(s traffic.AddressSet) bool {
	_, ok := hostOf(s)
	return ok
}

func mustHost(s traffic.AddressSet) netip.Addr {
	a, _ := hostOf(s)
	return a
}

func inlineHost(a netip.Addr) firemon.AddressRef { return firemon.InlineAddress(firemon.HostEntry(a)) }

func refs(names []string) []firemon.AddressRef {
	out := make([]firemon.AddressRef, len(names))
	for i, n := range names {
		out[i] = firemon.NamedAddress(n)
	}
	return out
}
