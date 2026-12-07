package query

import (
	"cmp"
	"context"
	"slices"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// NATRole is how an address takes part in a NAT rule.
type NATRole uint8

// NAT roles.
const (
	NATRoleUnset NATRole = iota
	// NATRoleOutbound: the address is a source the rule translates when it
	// goes out.
	NATRoleOutbound
	// NATRolePublished: the address is an internal server the rule
	// publishes at a public address.
	NATRolePublished
	// NATRoleInbound: the address is public; the rule translates it to an
	// internal one.
	NATRoleInbound
	// NATRolePool: the address is one sources are translated to.
	NATRolePool
	// NATRoleExempt: the rule matches the address and translates nothing.
	NATRoleExempt
)

// String returns the role name used in JSON output.
func (r NATRole) String() string {
	switch r {
	case NATRoleUnset:
		return "unset"
	case NATRoleOutbound:
		return "outbound"
	case NATRolePublished:
		return "published"
	case NATRoleInbound:
		return "inbound"
	case NATRolePool:
		return "pool"
	case NATRoleExempt:
		return "exempt"
	default:
		return "invalid"
	}
}

// MarshalText implements encoding.TextMarshaler.
func (r NATRole) MarshalText() ([]byte, error) { return []byte(r.String()), nil }

// NATState describes a NAT entry for the address and service looked up.
type NATState uint8

// NAT states.
const (
	NATStateUnset NATState = iota
	// NATStateActive: the entry translated the evaluated traffic.
	NATStateActive
	// NATStateShadowed: an earlier rule of the same list matches all of
	// the entry's traffic first.
	NATStateShadowed
	// NATStateDisabled: the entry is disabled.
	NATStateDisabled
	// NATStatePossible: the entry cannot be evaluated exactly offline.
	NATStatePossible
	// NATStatePartiallyShadowed: both this entry and earlier entries translate parts of the request.
	NATStatePartiallyShadowed
)

// String returns the state name used in JSON output.
func (s NATState) String() string {
	switch s {
	case NATStateUnset:
		return "unset"
	case NATStateActive:
		return "active"
	case NATStateShadowed:
		return "shadowed"
	case NATStateDisabled:
		return "disabled"
	case NATStatePossible:
		return "possible"
	case NATStatePartiallyShadowed:
		return "partially-shadowed"
	default:
		return "invalid"
	}
}

// MarshalText implements encoding.TextMarshaler.
func (s NATState) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// NATUse is one NAT entry an address takes part in.
type NATUse struct {
	Rule   *firemon.NATRule       `json:"-"`
	Static *firemon.StaticMapping `json:"-"`
	RuleID string                 `json:"rule_id"`
	Role   NATRole                `json:"role"`
	Side   firemon.NATKind        `json:"side"`
	// The rule's configured routing and zone constraints. For a static entry,
	// From is its internal source zone list and MappedZones its public side.
	VirtualRouter   string   `json:"virtual_router,omitempty"`
	EgressInterface string   `json:"egress_interface,omitempty"`
	From            []string `json:"from_zones,omitempty"`
	To              []string `json:"to_zones,omitempty"`
	MappedZones     []string `json:"mapped_zones,omitempty"`
	// Mode identifies the dynamic translation even when its pool cannot be resolved.
	FixedAddress        bool                    `json:"fixed_address,omitempty"`
	PortTranslation     bool                    `json:"port_translation,omitempty"`
	Bidirectional       bool                    `json:"bidirectional,omitempty"`
	RewritesSource      bool                    `json:"rewrites_source,omitempty"`
	RewritesDestination bool                    `json:"rewrites_destination,omitempty"`
	Mode                firemon.TranslationMode `json:"translation_mode,omitzero"`
	// Match is what the entry matches before translation: the public
	// address and port of a destination translation, the sources of a
	// source translation.
	Match traffic.Space `json:"match"`
	// Translated is what the translated side becomes; Interface names the
	// egress interface whose address source NAT uses when there is no
	// fixed address.
	Translated traffic.AddressSet `json:"translated"`
	Interface  string             `json:"interface,omitempty"`
	// FirstMatches contains only traffic actually decided by this entry on a
	// resolved path. Match and Query above describe the broader rule selectors.
	FirstMatches []NATMatch `json:"first_matches,omitempty"`
	// Service is the destination service after translation (the internal
	// port of a published server).
	Service traffic.ServiceSet `json:"service"`
	// RuleNumber is the one-based position in the physical NAT table.
	RuleNumber int      `json:"rule_number,omitempty"`
	State      NATState `json:"state"`
	ShadowedBy string   `json:"shadowed_by,omitempty"`
	// Query is the matching pre-NAT traffic. QueryServiceAfter is the same service
	// in the translated tuple, including its original source-port restriction.
	Query             traffic.Space      `json:"query"`
	ConfirmedMatch    bool               `json:"confirmed_match,omitempty"`
	QueryServiceAfter traffic.ServiceSet `json:"query_service_after"`
	SourceLines       []string           `json:"rule_configuration,omitempty"`
	ObjectLines       []string           `json:"referenced_objects,omitempty"`
	Review            []string           `json:"review,omitempty"`
	// LookupSide distinguishes the two address operands of a NAT exemption.
	LookupSide firemon.NATKind `json:"exempt_lookup_side,omitzero"`
}

// ForMatch narrows a configuration entry to one path proven by the first-match evaluator.
func (u NATUse) ForMatch(match NATMatch) NATUse {
	u.State, u.ConfirmedMatch = NATStateActive, true
	u.Query, u.Translated, u.QueryServiceAfter = match.Before, match.Address, match.ServiceAfter
	u.FirstMatches = []NATMatch{match}
	u.ShadowedBy, u.Review = "", nil
	return u
}

// NATMatch pairs the original packet scope with its translation on one exit.
// A dynamic pool retains all eligible addresses. A static mapping preserves
// the offset of the matched hosts. Exemptions leave Address empty.
type NATMatch struct {
	Before       traffic.Space      `json:"before"`
	After        traffic.Space      `json:"after"`
	Address      traffic.AddressSet `json:"address"`
	ServiceAfter traffic.ServiceSet `json:"service_after"`
	// SourcePortDynamic indicates source PAT on this path. A transport
	// source port in After is allocated by the device for each session.
	SourcePortDynamic bool   `json:"source_port_dynamic,omitempty"`
	EgressInterface   string `json:"egress_interface,omitempty"`
	EgressZone        string `json:"egress_zone,omitempty"`
	PolicyRouteID     string `json:"policy_route_id,omitempty"`
}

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

// natLists returns the NAT rule lists in the order they apply: one list by
// precedence on single-order vendors, the destination list then the source
// list on the others.
func (e *Engine) natLists() [][]*firemon.NATRule {
	if e.fw.Semantics().NATOrder == firemon.NATOrderSingle {
		all := e.fw.NATRules()
		slices.SortStableFunc(all, func(a, b *firemon.NATRule) int { return cmp.Compare(a.Spec().Precedence, b.Spec().Precedence) })
		return [][]*firemon.NATRule{all}
	}
	dst := e.fw.NATRulesFor(firemon.NATKindDestination)
	var src []*firemon.NATRule
	for _, r := range e.fw.NATRulesFor(firemon.NATKindSource) {
		if !slices.Contains(dst, r) {
			src = append(src, r)
		}
	}
	return [][]*firemon.NATRule{dst, src}
}

func ruleUses(r *firemon.NATRule, i int, list []*firemon.NATRule, addr traffic.AddressSet, svc traffic.ServiceSet, interfaceAddress bool) []NATUse {
	m := r.Bound()
	internal := m.Service // the destination service after translation
	if port := r.Spec().TranslatedDestination.Port; port != 0 {
		internal = m.Service.WithDestinationPort(port)
	}
	if !m.Service.Overlaps(svc) && !internal.Overlaps(svc) {
		return nil
	}
	spec := r.Spec()
	base := NATUse{Rule: r, RuleID: spec.ID, Match: r.Match(), RuleNumber: r.RuleNumber(),
		VirtualRouter: spec.VirtualRouter, EgressInterface: spec.Egress, From: slices.Clone(spec.From), To: slices.Clone(spec.To)}
	base.State, base.ShadowedBy = ruleState(r, list[:i])
	var out []NATUse
	add := func(role NATRole, side firemon.NATKind) {
		u := base
		u.Role, u.Side = role, side
		u.Mode = r.Translation(side).Mode
		u.Translated = r.Translated(side)
		if side == firemon.NATKindSource && u.Mode == firemon.TranslationModeInterface && u.Translated.IsEmpty() {
			u.Interface = cmp.Or(r.Translation(side).Interface, r.Spec().Egress)
		}
		u.Service = u.Match.Service
		if side == firemon.NATKindDestination && spec.TranslatedDestination.Port != 0 {
			u.Service = u.Service.WithDestinationPort(spec.TranslatedDestination.Port)
		}
		out = append(out, u)
	}
	switch {
	case r.Exempts():
		if m.Src.Overlaps(addr) {
			add(NATRoleExempt, spec.TableSide())
			out[len(out)-1].LookupSide = firemon.NATKindSource
		}
		if m.Dst.Overlaps(addr) {
			add(NATRoleExempt, spec.TableSide())
			out[len(out)-1].LookupSide = firemon.NATKindDestination
		}
		return out
	case r.Translates(firemon.NATKindDestination):
		if m.Dst.Overlaps(addr) && m.Service.Overlaps(svc) {
			add(NATRoleInbound, firemon.NATKindDestination)
		}
		if r.Translated(firemon.NATKindDestination).Overlaps(addr) && internal.Overlaps(svc) {
			add(NATRolePublished, firemon.NATKindDestination)
		}
	}
	if m.Service.Overlaps(svc) && r.Translates(firemon.NATKindSource) && r.Translation(firemon.NATKindSource).Mode != firemon.TranslationModeNone {
		if m.Src.Overlaps(addr) {
			add(NATRoleOutbound, firemon.NATKindSource)
		}
		pool := r.Translated(firemon.NATKindSource)
		if pool.Overlaps(addr) || (pool.IsEmpty() && interfaceAddress && r.Translation(firemon.NATKindSource).Mode == firemon.TranslationModeInterface) {
			add(NATRolePool, firemon.NATKindSource)
		}
	}
	return out
}

// ruleState says whether a rule takes effect after the rules before it in
// its list: an enabled, exact earlier rule for the same zones that matches
// all of its traffic takes it first.
func ruleState(r *firemon.NATRule, before []*firemon.NATRule) (NATState, string) {
	switch {
	case r.Spec().Disabled:
		return NATStateDisabled, ""
	case !r.Decidable():
		return NATStatePossible, ""
	}
	for _, e := range before {
		s := e.Spec()
		if s.Disabled || !e.Decidable() {
			continue
		}
		if (s.VirtualRouter == "" || s.VirtualRouter == r.Spec().VirtualRouter) && zonesCover(s.From, r.Spec().From) && zonesCover(s.To, r.Spec().To) && (s.Egress == "" || s.Egress == r.Spec().Egress) &&
			e.Match().ContainsSpace(r.Match()) {
			return NATStateShadowed, s.ID
		}
	}
	return NATStateActive, ""
}

// zonesCover reports whether zone list a admits every zone b does; empty
// means any.
func zonesCover(a, b []string) bool {
	if len(a) == 0 {
		return true
	}
	if len(b) == 0 {
		return false
	}
	for _, z := range b {
		if !slices.Contains(a, z) {
			return false
		}
	}
	return true
}

func (e *Engine) staticUses(m *firemon.StaticMapping, addr traffic.AddressSet) []NATUse {
	state := NATStateActive
	switch {
	case m.Spec().Disabled:
		state = NATStateDisabled
	case !m.Decidable():
		state = NATStatePossible
	}
	spec := m.Spec()
	base := NATUse{Static: m, RuleID: spec.ID, RuleNumber: m.RuleNumber(), State: state, Service: traffic.AnyService(),
		VirtualRouter: spec.VirtualRouter, From: slices.Clone(spec.From), MappedZones: slices.Clone(spec.Zones)}
	var out []NATUse
	if inside := m.Real().Intersect(addr); !inside.IsEmpty() {
		u := base
		u.Role, u.Side = NATRolePublished, firemon.NATKindDestination
		u.Match = traffic.Space{Src: traffic.AnyAddress(), Dst: m.ToMapped(inside), Service: traffic.AnyService()}
		u.Translated = inside
		out = append(out, u)
	}
	sem := e.fw.Semantics()
	if inside := sem.PolicyAddresses(m.Real()).Intersect(addr); !spec.InboundOnly && !inside.IsEmpty() {
		u := base
		u.Role, u.Side = NATRoleOutbound, firemon.NATKindSource
		u.Match = traffic.Space{Src: inside, Dst: traffic.AnyAddress(), Service: traffic.AnyService()}
		u.Translated = m.ToMapped(inside)
		out = append(out, u)
	}
	if mapped := sem.PolicyAddresses(m.Mapped()).Intersect(addr); !mapped.IsEmpty() {
		u := base
		u.Role, u.Side = NATRoleInbound, firemon.NATKindDestination
		u.Match = traffic.Space{Src: traffic.AnyAddress(), Dst: mapped, Service: traffic.AnyService()}
		u.Translated = m.ToReal(mapped)
		out = append(out, u)
		// Source translation pools retain literal addresses.
		if mapped = mapped.Intersect(m.Mapped()); !m.Spec().InboundOnly && !mapped.IsEmpty() {
			u.Role, u.Side = NATRolePool, firemon.NATKindSource
			u.Match.Src, u.Match.Dst = m.ToReal(mapped), traffic.AnyAddress()
			u.Translated = mapped
			out = append(out, u)
		}
	}
	return out
}

// addressZones returns the zones the firewall routes addr to, in its
// requested routing context; empty when it routes it nowhere.
func (e *Engine) addressZones(vr string, addr traffic.AddressSet) []string {
	egress, missed := e.fw.Forward(vr, addr)
	var out []string
	if !missed.IsEmpty() {
		out = append(out, "")
	}
	for _, x := range egress {
		if x.Zone != "" && !slices.Contains(out, x.Zone) {
			out = append(out, x.Zone)
		}
	}
	return out
}

// A wildcard match is relevant in the zones on its own side. Explicit
// address references are retained even when routing evidence is absent.
func relevant(u NATUse, addr traffic.AddressSet, zones []string) bool {
	m := u.lookupBound()
	switch u.Role {
	case NATRoleOutbound:
		return lookupSide(m.Src, addr, u.From, zones)
	case NATRoleExempt:
		if u.LookupSide == firemon.NATKindDestination {
			return lookupSide(m.Dst, addr, u.To, zones)
		}
		return lookupSide(m.Src, addr, u.From, zones)
	case NATRoleInbound, NATRolePublished, NATRolePool, NATRoleUnset:
	}
	return true
}

func lookupSide(side, addr traffic.AddressSet, allowed, zones []string) bool {
	if !side.Overlaps(addr) {
		return false
	}
	if !isAny(side) || len(allowed) == 0 || len(zones) == 0 || slices.Contains(zones, "") {
		return true
	}
	return slices.ContainsFunc(zones, func(z string) bool { return slices.Contains(allowed, z) })
}

// natEffect checks by evaluating the rule's own traffic whether the rule
// is the one that translates it: an earlier rule of the list that takes
// the traffic first makes it shadowed, whatever the static comparison
// said. Entries the evaluation cannot settle keep their state.
func (e *Engine) natEffect(ctx context.Context, u NATUse, arrivals []Request, bind func(Request) ([]Request, bool)) NATUse {
	if u.State == NATStateDisabled {
		return u
	}
	if u.State == NATStatePossible {
		if u.Rule != nil {
			u.Review = append(u.Review, u.Rule.Issues()...)
		} else {
			u.Review = append(u.Review, u.Static.Issues()...)
		}
		return u
	}
	requests := arrivals
	if bind != nil {
		requests = nil
		for _, req := range arrivals {
			if ctx.Err() != nil {
				break
			}
			parts, conflict := bind(req)
			requests = append(requests, parts...)
			if conflict {
				u.Review = append(u.Review, "zone binding could not be verified")
			}
		}
	}
	cov := natCoverage{allShadowed: true, review: u.Review}
	for _, r := range requests {
		if ctx.Err() != nil {
			break
		}
		res, err := e.QueryContext(ctx, r)
		if err != nil || res.Incomplete {
			cov.review = append(cov.review, "evaluation incomplete")
			continue
		}
		if res.ZonesNeeded || len(res.UnknownZones) > 0 {
			cov.review = append(cov.review, "security zones unresolved")
		}
		e.recordNATPaths(&cov, u, r, res.Paths)
	}
	u.Review = cov.review
	u.FirstMatches = cov.matches
	slices.Sort(u.Review)
	u.Review = slices.Compact(u.Review)
	switch {
	case len(u.Review) > 0:
		u.ConfirmedMatch = len(cov.matches) > 0
		u.State, u.ShadowedBy = NATStatePossible, ""
	case len(cov.matches) > 0 && len(cov.others) > 0:
		u.State, u.ShadowedBy = NATStatePartiallyShadowed, strings.Join(cov.others, ",")
	case len(cov.matches) > 0:
		u.State, u.ShadowedBy = NATStateActive, ""
	case cov.allShadowed && len(cov.others) > 0:
		u.State, u.ShadowedBy = NATStateShadowed, strings.Join(cov.others, ",")
	case u.State != NATStateShadowed:
		u.State = NATStatePossible
		u.Review = []string{"no verified first match on a forwarding path"}
	}
	return u
}

type natCoverage struct {
	allShadowed    bool
	others, review []string
	matches        []NATMatch
}

func (e *Engine) recordNATPaths(cov *natCoverage, u NATUse, r Request, paths []Path) {
	for _, p := range paths {
		eligible, maybe := e.lookupPathSpace(u, p, r)
		if maybe {
			cov.review = append(cov.review, "conditional forwarding or NAT")
		}
		if eligible.IsEmpty() {
			continue
		}
		if len(p.NATUncertain) > 0 || len(p.Conditions) > 0 {
			cov.review = append(cov.review, "conditional forwarding or NAT")
			continue
		}
		missing := e.recordFirstMatches(cov, u, p, eligible)
		if !missing.IsEmpty() {
			cov.allShadowed = false
			if u.State != NATStateShadowed {
				cov.review = append(cov.review, "no verified first match on a forwarding path")
			}
		}
	}
}

func (e *Engine) recordFirstMatches(cov *natCoverage, u NATUse, p Path, eligible traffic.Region) traffic.Region {
	missing := eligible
	for _, h := range e.lookupPathHits(p, u.Side) {
		for _, space := range h.Space.Spaces() {
			covered := eligible.Intersect(space)
			if covered.IsEmpty() {
				continue
			}
			switch {
			case h.Rule == u.Rule && h.Static == u.Static && h.Side == u.Side:
				for _, part := range covered.Spaces() {
					before := part
					if u.Side == firemon.NATKindSource && e.fw.Semantics().NATOrder != firemon.NATOrderSingle {
						before = p.destinationTranslation().Before(part)
					}
					cov.recordTranslation(p, h, before)
				}
			case e.natPrecedes(h, u):
				ref := NATRef{Rule: h.Rule, Static: h.Static}
				if id := ref.ID(); id != "" && !slices.Contains(cov.others, id) {
					cov.others = append(cov.others, id)
				}
			default:
				continue
			}
			missing = missing.Subtract(space)
		}
	}
	return missing
}

// recordTranslation preserves both endpoints when one rule rewrites them
// together or when a destination translation is followed by separate source NAT.
func (cov *natCoverage) recordTranslation(p Path, h NATHit, before traffic.Space) {
	remaining := traffic.NewRegion(before)
	record := func(original, after traffic.Space, dynamicSourcePort bool) {
		m := NATMatch{Before: original, After: after, Address: h.Translated, ServiceAfter: after.Service, SourcePortDynamic: dynamicSourcePort,
			EgressInterface: p.Egress, EgressZone: p.To, PolicyRouteID: p.PolicyRoute}
		if !m.Address.IsEmpty() {
			if h.Side == firemon.NATKindSource {
				m.Address = after.Src
			} else {
				m.Address = after.Dst
			}
		}
		cov.addMatch(m)
	}
	for _, translation := range p.Translations() {
		for _, part := range remaining.Intersect(translation.Original).Spaces() {
			record(part, translation.Forward(part), translation.dynamicSourcePort)
		}
		remaining = remaining.Subtract(translation.Original)
	}
	for _, part := range remaining.Spaces() {
		record(part, part, false)
	}
}

// Address projections may merge along a single axis when it passes through
// unchanged or has one common translated range for both original ranges.
func mergeProjection(a, b, afterA, afterB traffic.AddressSet) bool {
	return afterA.Equal(afterB) || a.Equal(afterA) && b.Equal(afterB)
}

// Merge only one varying address dimension. Combining both would invent
// source/destination pairs that the device never translated.
func (cov *natCoverage) addMatch(m NATMatch) {
	if m.Before.IsEmpty() {
		return
	}
	for i := range cov.matches {
		prior := &cov.matches[i]
		if prior.EgressInterface != m.EgressInterface || prior.EgressZone != m.EgressZone || prior.PolicyRouteID != m.PolicyRouteID || !prior.Address.Equal(m.Address) ||
			prior.SourcePortDynamic != m.SourcePortDynamic || !prior.Before.Service.Equal(m.Before.Service) || !prior.ServiceAfter.Equal(m.ServiceAfter) {
			continue
		}
		if prior.Before.Src.Equal(m.Before.Src) && prior.After.Src.Equal(m.After.Src) && mergeProjection(prior.Before.Dst, m.Before.Dst, prior.After.Dst, m.After.Dst) {
			prior.After.Dst = prior.After.Dst.Union(m.After.Dst)
			prior.Before.Dst = prior.Before.Dst.Union(m.Before.Dst)
			return
		}
		if prior.Before.Dst.Equal(m.Before.Dst) && prior.After.Dst.Equal(m.After.Dst) && mergeProjection(prior.Before.Src, m.Before.Src, prior.After.Src, m.After.Src) {
			prior.After.Src = prior.After.Src.Union(m.After.Src)
			prior.Before.Src = prior.Before.Src.Union(m.Before.Src)
			return
		}
	}
	cov.matches = append(cov.matches, m)
}

// An overlapping later translation indicates that the candidate did not
// apply on this path, not that the later rule shadowed it.
func (e *Engine) natPrecedes(hit NATHit, u NATUse) bool {
	if e.fw.Semantics().NATOrder == firemon.NATOrderSingle || (u.Static == nil) == (hit.Static == nil) {
		return hit.RuleNumber < u.RuleNumber
	}
	return (hit.Static != nil) == e.fw.Semantics().StaticNATFirst
}

// A partially resolved selector still indexes possible matches. Its configured,
// resolved part remains available in Match; the upper bound only drives queries.
func (u NATUse) lookupBound() traffic.Space {
	if u.Rule != nil {
		return u.Rule.Bound()
	}
	return u.Match
}

func (u NATUse) lookupRequest(addr traffic.AddressSet, svc traffic.ServiceSet) Request {
	m := u.lookupBound()
	req := Request{Src: m.Src, Dst: m.Dst, Service: m.Service.Intersect(svc), VirtualRouter: u.VirtualRouter, Strict: true}
	switch u.Role {
	case NATRoleOutbound:
		req.Src = m.Src.Intersect(addr)
	case NATRoleInbound:
		req.Dst = m.Dst.Intersect(addr)
	case NATRolePublished:
		if u.Rule != nil {
			if mapping := u.Rule.OffsetMapping(u.Side); mapping != nil {
				req.Dst = req.Dst.Intersect(mapping.ToMapped(addr))
			}
		}
		if u.Rule != nil && u.Rule.Translation(firemon.NATKindDestination).Port != 0 {
			// The lookup names the backend port. Recover its possible public
			// ports while retaining the requested protocol and source ports.
			req.Service = rewriteDestinationPorts(m.Service.WithDestinationPort(u.Rule.Spec().TranslatedDestination.Port).Intersect(svc), m.Service)
		}
	case NATRoleExempt:
		if u.LookupSide == firemon.NATKindDestination {
			req.Dst = m.Dst.Intersect(addr)
		} else {
			req.Src = m.Src.Intersect(addr)
		}
	case NATRolePool:
		if u.Rule != nil {
			if mapping := u.Rule.OffsetMapping(u.Side); mapping != nil {
				req.Src = req.Src.Intersect(mapping.ToReal(addr))
			}
		}
	case NATRoleUnset:
	}
	return req
}

// lookupPathSpace checks the candidate's own selectors even when an earlier
// rule won first. DNAT compares the zone of the original destination. Separate
// post-routing SNAT instead compares the egress of the translated destination.
func (e *Engine) lookupPathSpace(u NATUse, p Path, r Request) (traffic.Region, bool) {
	if e.fw.Semantics().NATOrder == firemon.NATOrderSingle || u.Side == firemon.NATKindDestination {
		r.natExit = p.natExit
		table, _ := e.fw.RoutingTable(r.VirtualRouter)
		entry := natEntry{rule: u.Rule, static: u.Static, inbound: u.Static != nil && u.Side == firemon.NATKindDestination}
		in := hop{vr: r.VirtualRouter, zone: p.From, iface: p.Ingress}
		hit, maybe, _ := e.classify(entry, p.Original, in, table, r)
		return traffic.DisjointRegion(hit...), len(maybe) > 0
	}
	from, to := u.From, u.To
	if u.Static != nil {
		to = u.MappedZones
	}
	zones := zoneApplies(from, to, p.From, p.To)
	iface := e.egressFits(u.EgressInterface, hop{vr: p.EgressVirtualRouter, zone: p.To, iface: p.Egress})
	if zones == appliesNo || iface == appliesNo {
		return traffic.Region{}, false
	}
	part := p.Translated.Intersect(u.Match)
	return traffic.NewRegion(part), !part.IsEmpty() && (zones == appliesMaybe || iface == appliesMaybe)
}

// A shared first-match table can be shadowed by a translation of either side.
func (e *Engine) lookupPathHits(p Path, side firemon.NATKind) []NATHit {
	single := e.fw.Semantics().NATOrder == firemon.NATOrderSingle
	var out []NATHit
	if p.DestinationNAT != nil && (single || p.DestinationNAT.Side == side) {
		out = append(out, *p.DestinationNAT)
	}
	for _, hits := range [][]NATHit{p.SourceNAT, p.Exemptions} {
		for _, h := range hits {
			if single || h.Side == side {
				out = append(out, h)
			}
		}
	}
	return out
}
