package query

import (
	"cmp"
	"context"
	"slices"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// NATLookupOptions narrows a reverse lookup to one routing context and
// optional pre-NAT endpoints. Inventory may supply known zones for the
// address and split pre-NAT requests by the protected network bindings.
type NATLookupOptions struct {
	VirtualRouter       string
	Source, Destination traffic.AddressSet
	AddressZones        []string
	// Origins restrict source-side lookups to traffic that can arrive at
	// this firewall. A nil slice leaves standalone device lookups unrestricted.
	Origins []NATArrival
	// WildcardDestinations places inbound traffic when the rule itself
	// identifies no VIP. Explicit publications can be found on any edge.
	WildcardDestinations []NATArrival
	Bind                 func(Request) (requests []Request, conflicted bool)
}

// NATArrival is traffic placed at one firewall. Ambiguous ownership still
// supplies a candidate but cannot establish a first match on that device.
type NATArrival struct {
	Request
	Ambiguous bool
}

// NATLookupRouters lists the contexts a NAT lookup checks. A policy-only
// export can retain a complete NAT rulebase without a forwarding table.
func NATLookupRouters(fw *firemon.Firewall) []string {
	routers := fw.VirtualRouters()
	if len(routers) == 0 {
		return []string{fw.Semantics().DefaultVirtualRouter}
	}
	return routers
}

// NATLookup searches every configured routing context, keeping each result scoped.
func (e *Engine) NATLookup(addr traffic.AddressSet, svc traffic.ServiceSet) []NATUse {
	var out []NATUse
	for _, vr := range NATLookupRouters(e.fw) {
		out = append(out, e.NATLookupIn(addr, svc, NATLookupOptions{VirtualRouter: vr})...)
	}
	return out
}

// NATLookupIn searches the chosen routing context, using the device default
// when the caller leaves VirtualRouter empty.
func (e *Engine) NATLookupIn(addr traffic.AddressSet, svc traffic.ServiceSet, opts NATLookupOptions) []NATUse {
	out, _ := e.NATLookupInContext(context.Background(), addr, svc, opts)
	return out
}

// NATLookupInContext checks rule uses and their effective paths with cancellation.
func (e *Engine) NATLookupInContext(ctx context.Context, addr traffic.AddressSet, svc traffic.ServiceSet, opts NATLookupOptions) ([]NATUse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	e = e.atDNS(e.now())
	if svc.IsEmpty() {
		svc = traffic.AnyService()
	}
	vr := cmp.Or(opts.VirtualRouter, e.fw.Semantics().DefaultVirtualRouter)
	if _, ok := e.fw.RoutingTable(vr); !ok && vr != e.fw.Semantics().DefaultVirtualRouter {
		return nil, nil
	}
	opts.VirtualRouter = vr
	if opts.AddressZones == nil {
		opts.AddressZones = e.addressZones(vr, addr)
	}
	interfaceAddress := slices.ContainsFunc(e.fw.Interfaces(), func(i firemon.Interface) bool {
		return !i.Management && i.HostAddresses().Overlaps(addr)
	})
	var out []NATUse
	add := func(u NATUse) {
		if hit, ok := e.lookupUse(ctx, u, addr, svc, opts); ok {
			out = append(out, hit)
		}
	}
	for _, list := range e.natLists() {
		for i, r := range list {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if !r.InVirtualRouter(vr) {
				continue
			}
			for _, u := range ruleUses(r, i, list, addr, svc, interfaceAddress) {
				add(u)
			}
		}
	}
	for _, m := range e.fw.StaticMappings() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !m.InVirtualRouter(vr) {
			continue
		}
		for _, u := range e.staticUses(m, addr) {
			add(u)
		}
	}
	if e.fw.Semantics().NATOrder == firemon.NATOrderSingle {
		slices.SortStableFunc(out, func(a, b NATUse) int { return cmp.Compare(a.RuleNumber, b.RuleNumber) })
	}
	return slices.DeleteFunc(out, func(u NATUse) bool { return poolAsSource(u, out) }), ctx.Err()
}

func (e *Engine) lookupUse(ctx context.Context, u NATUse, addr traffic.AddressSet, svc traffic.ServiceSet, opts NATLookupOptions) (NATUse, bool) {
	if !e.inLookupContext(u, opts.VirtualRouter) || !relevant(u, addr, opts.AddressZones) {
		return NATUse{}, false
	}
	u.VirtualRouter = opts.VirtualRouter
	req := u.lookupRequest(addr, svc)
	if !opts.Source.IsEmpty() {
		req.Src = req.Src.Intersect(opts.Source)
	}
	if !opts.Destination.IsEmpty() {
		req.Dst = req.Dst.Intersect(opts.Destination)
	}
	if req.empty() {
		return NATUse{}, false
	}
	requests := []Request{req}
	if arrivals := opts.arrivals(u); arrivals != nil {
		var ambiguous bool
		requests, ambiguous = natArrivals(req, arrivals)
		if ambiguous {
			u.Review = append(u.Review, "address ownership unresolved")
		} else if len(requests) == 0 {
			return NATUse{}, false
		}
	}
	u.Query = traffic.Space{Src: req.Src, Dst: req.Dst, Service: req.Service}
	u.QueryServiceAfter = req.Service
	if u.Rule != nil {
		n := u.Rule.Spec()
		u.SourceLines = e.fw.NATSource(n.VirtualRouter, n.TableSide(), n.ID)
		if n.TranslatedDestination.Port != 0 {
			u.QueryServiceAfter = req.Service.WithDestinationPort(n.TranslatedDestination.Port)
		}
	} else {
		u.SourceLines = e.fw.NATSource(u.Static.Spec().VirtualRouter, firemon.NATKindUnset, u.RuleID)
	}
	e.describeTranslation(&u, opts.VirtualRouter)
	u = e.natEffect(ctx, u, requests, opts.Bind)
	u.FirstMatches = slices.DeleteFunc(u.FirstMatches, func(m NATMatch) bool {
		return (u.Role == NATRolePool || u.Role == NATRolePublished) && !m.Address.Overlaps(addr)
	})
	u.ConfirmedMatch = len(u.FirstMatches) > 0
	if u.Mode == firemon.TranslationModeInterface && u.Side == firemon.NATKindSource {
		if u.Translated.IsEmpty() {
			for _, m := range u.FirstMatches {
				u.Translated = u.Translated.Union(m.Address)
			}
		}
		u.Translated = familyOf(u.Translated, req.Src)
		if u.Role == NATRolePool {
			u.Translated = u.Translated.Intersect(addr)
			if u.Translated.IsEmpty() {
				return NATUse{}, false
			}
		}
	}
	return u, true
}

func (e *Engine) describeTranslation(u *NATUse, vr string) {
	if u.Rule != nil {
		translation := u.Rule.Translation(u.Side)
		spec := u.Rule.Spec()
		u.FixedAddress, u.PortTranslation = translation.StaticIP, translation.PortTranslation
		if u.FixedAddress && u.Side == firemon.NATKindSource {
			u.Bidirectional = slices.ContainsFunc(e.fw.StaticMappings(), func(m *firemon.StaticMapping) bool {
				reverse := m.Spec()
				return reverse.InboundOnly && reverse.ID == spec.ID && reverse.Precedence == spec.Precedence && m.InVirtualRouter(vr)
			})
		}
		u.RewritesSource = spec.TranslatedSource.Mode > firemon.TranslationModeNone
		u.RewritesDestination = spec.TranslatedDestination.Mode > firemon.TranslationModeNone
	} else {
		u.FixedAddress = true
		u.Bidirectional = true
		u.RewritesSource, u.RewritesDestination = u.Side == firemon.NATKindSource, u.Side == firemon.NATKindDestination
	}
}

func (opts NATLookupOptions) arrivals(u NATUse) []NATArrival {
	if u.Role == NATRoleOutbound || u.Role == NATRoleExempt && u.LookupSide == firemon.NATKindSource {
		return opts.Origins
	}
	if isAny(u.lookupBound().Dst) && (u.Role == NATRoleInbound || u.Role == NATRoleExempt) {
		return opts.WildcardDestinations
	}
	return nil
}

func natArrivals(req Request, origins []NATArrival) (out []Request, ambiguous bool) {
	for _, origin := range origins {
		r := req
		r.Src, r.Dst = r.Src.Intersect(origin.Src), r.Dst.Intersect(origin.Dst)
		r.Service = r.Service.Intersect(origin.Service)
		if r.empty() {
			continue
		}
		if origin.Ambiguous {
			ambiguous = true
			continue
		}
		r.FromZone, r.IngressInterface = origin.FromZone, origin.IngressInterface
		out = append(out, r)
	}
	return out, ambiguous
}

// A global rule can receive traffic only from interfaces of this router.
// A zone with no configured interface remains possible in a partial backup.
func (e *Engine) inLookupContext(u NATUse, vr string) bool {
	if u.VirtualRouter != "" {
		return vr == u.VirtualRouter
	}
	ingress := u.From
	if u.Static != nil && u.Side == firemon.NATKindDestination {
		ingress = u.MappedZones
	}
	if len(ingress) > 0 {
		return slices.ContainsFunc(ingress, func(z string) bool {
			return e.fw.ZoneInterfaceCount(z) == 0 || len(e.fw.ZoneInterfaces(z, vr)) > 0
		})
	}
	if vr == e.fw.Semantics().DefaultVirtualRouter {
		return true
	}
	return slices.ContainsFunc(e.fw.Interfaces(), func(i firemon.Interface) bool { return !i.Management && i.VirtualRouter == vr })
}

// poolAsSource reports an outbound entry that matches the address only
// because the rule takes any source, when the same rule translates to the
// address: the address is the rule's pool, not one of its sources.
func poolAsSource(u NATUse, all []NATUse) bool {
	if u.Role != NATRoleOutbound || u.Rule == nil || !isAny(u.Match.Src) {
		return false
	}
	return slices.ContainsFunc(all, func(o NATUse) bool { return o.Rule == u.Rule && o.Role == NATRolePool })
}
