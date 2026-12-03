package query

import (
	"cmp"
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
	ID     string                 `json:"id"`
	Role   NATRole                `json:"role"`
	Side   firemon.NATKind        `json:"side"`
	// The rule's configured routing and zone constraints. For a static entry,
	// From is its internal source zone list and MappedZones its public side.
	VirtualRouter string   `json:"virtual_router,omitempty"`
	Egress        string   `json:"egress,omitempty"`
	From          []string `json:"from_zones,omitempty"`
	To            []string `json:"to_zones,omitempty"`
	MappedZones   []string `json:"mapped_zones,omitempty"`
	// Mode identifies the dynamic translation even when its pool cannot be resolved.
	Mode firemon.TranslationMode `json:"translation_mode,omitzero"`
	// Match is what the entry matches before translation: the public
	// address and port of a destination translation, the sources of a
	// source translation.
	Match traffic.Space `json:"match"`
	// Translated is what the translated side becomes; Interface names the
	// egress interface whose address source NAT uses when there is no
	// fixed address.
	Translated traffic.AddressSet `json:"translated"`
	Interface  string             `json:"interface,omitempty"`
	// Service is the destination service after translation (the internal
	// port of a published server).
	Service traffic.ServiceSet `json:"service"`
	// Position is the one-based position in the physical NAT table.
	Position   int      `json:"position,omitempty"`
	State      NATState `json:"state"`
	ShadowedBy string   `json:"shadowed_by,omitempty"`
	// Query is the matching pre-NAT traffic. QueryServiceAfter is the same service
	// in the translated tuple, including its original source-port restriction.
	Query             traffic.Space      `json:"query"`
	ConfirmedMatch    bool               `json:"confirmed_match,omitempty"`
	QueryServiceAfter traffic.ServiceSet `json:"query_service_after"`
	SourceLines       []string           `json:"rule_configuration,omitempty"`
	Review            []string           `json:"review,omitempty"`
	// LookupSide distinguishes the two address operands of a NAT exemption.
	LookupSide firemon.NATKind `json:"exempt_lookup_side,omitzero"`
}

// NATLookupOptions narrows a reverse lookup to one routing context and
// optional pre-NAT endpoints. Inventory may supply known zones for the
// address and split pre-NAT requests by the protected network bindings.
type NATLookupOptions struct {
	VirtualRouter       string
	Source, Destination traffic.AddressSet
	AddressZones        []string
	Bind                func(Request) (requests []Request, conflicted bool)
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
	if svc.IsEmpty() {
		svc = traffic.AnyService()
	}
	vr := cmp.Or(opts.VirtualRouter, e.fw.Semantics().DefaultVirtualRouter)
	if _, ok := e.fw.RoutingTable(vr); !ok && vr != e.fw.Semantics().DefaultVirtualRouter {
		return nil
	}
	opts.VirtualRouter = vr
	if opts.AddressZones == nil {
		opts.AddressZones = e.addressZones(vr, addr)
	}
	var out []NATUse
	add := func(u NATUse) {
		if hit, ok := e.lookupUse(u, addr, svc, opts); ok {
			out = append(out, hit)
		}
	}
	for _, list := range e.natLists() {
		for i, r := range list {
			if !r.InVirtualRouter(vr) {
				continue
			}
			for _, u := range ruleUses(r, i, list, addr, svc) {
				add(u)
			}
		}
	}
	for _, m := range e.fw.StaticNATs() {
		if !m.InVirtualRouter(vr) {
			continue
		}
		for _, u := range e.staticUses(m, addr) {
			add(u)
		}
	}
	if e.fw.Semantics().NATOrder == firemon.NATOrderSingle {
		slices.SortStableFunc(out, func(a, b NATUse) int { return cmp.Compare(a.Position, b.Position) })
	}
	return slices.DeleteFunc(out, func(u NATUse) bool { return poolAsSource(u, out) })
}

func (e *Engine) lookupUse(u NATUse, addr traffic.AddressSet, svc traffic.ServiceSet, opts NATLookupOptions) (NATUse, bool) {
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
	u.Query = traffic.Space{Src: req.Src, Dst: req.Dst, Service: req.Service}
	u.QueryServiceAfter = req.Service
	if u.Rule != nil {
		n := u.Rule.Spec()
		u.SourceLines = e.fw.NATSource(n.VirtualRouter, n.TableSide(), n.ID)
		if n.TranslatedDestination.Port != 0 {
			u.QueryServiceAfter = req.Service.WithDestinationPort(n.TranslatedDestination.Port)
		}
	} else {
		u.SourceLines = e.fw.NATSource(u.Static.Spec().VirtualRouter, firemon.NATKindUnset, u.ID)
	}
	return e.natEffect(u, req, opts.Bind), true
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

func ruleUses(r *firemon.NATRule, i int, list []*firemon.NATRule, addr traffic.AddressSet, svc traffic.ServiceSet) []NATUse {
	m := r.Bound()
	internal := m.Service // the destination service after translation
	if port := r.Spec().TranslatedDestination.Port; port != 0 {
		internal = m.Service.WithDestinationPort(port)
	}
	if !m.Service.Overlaps(svc) && !internal.Overlaps(svc) {
		return nil
	}
	spec := r.Spec()
	base := NATUse{Rule: r, ID: spec.ID, Match: r.Match(), Position: r.Position() + 1,
		VirtualRouter: spec.VirtualRouter, Egress: spec.Egress, From: slices.Clone(spec.From), To: slices.Clone(spec.To)}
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
		if r.Translated(firemon.NATKindSource).Overlaps(addr) {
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
	base := NATUse{Static: m, ID: spec.ID, Position: m.Position() + 1, State: state, Service: traffic.AnyService(),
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
func (e *Engine) natEffect(u NATUse, req Request, bind func(Request) ([]Request, bool)) NATUse {
	if u.State == NATStateDisabled {
		return u
	}
	if u.State == NATStatePossible {
		if u.Rule != nil {
			u.Review = u.Rule.Issues()
		} else {
			u.Review = u.Static.Issues()
		}
		return u
	}
	requests := []Request{req}
	var conflicts bool
	if bind != nil {
		requests, conflicts = bind(req)
	}
	if conflicts {
		u.Review = append(u.Review, "zone binding could not be verified")
	}
	cov := natCoverage{allShadowed: true, review: u.Review}
	for _, r := range requests {
		res, err := e.Query(r)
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
	slices.Sort(u.Review)
	u.Review = slices.Compact(u.Review)
	switch {
	case len(u.Review) > 0:
		u.ConfirmedMatch = cov.matched
		u.State, u.ShadowedBy = NATStatePossible, ""
	case cov.matched && len(cov.others) > 0:
		u.State, u.ShadowedBy = NATStatePartiallyShadowed, strings.Join(cov.others, ",")
	case cov.matched:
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
	matched, allShadowed bool
	others, review       []string
}

func (e *Engine) recordNATPaths(cov *natCoverage, u NATUse, r Request, paths []Path) {
	candidate := NATRef{Rule: u.Rule, Static: u.Static}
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
		missing := eligible
		for _, h := range e.lookupPathHits(p, u.Side) {
			if !slices.ContainsFunc(h.Space.Spaces(), eligible.Overlaps) {
				continue
			}
			hit := NATRef{Rule: h.Rule, Static: h.Static}
			if hit == candidate {
				cov.matched = true
				missing = missing.SubtractRegion(h.Space)
				continue
			}
			if !e.natPrecedes(h, u) {
				continue
			}
			missing = missing.SubtractRegion(h.Space)
			if id := hit.ID(); id != "" && !slices.Contains(cov.others, id) {
				cov.others = append(cov.others, id)
			}
		}
		if !missing.IsEmpty() {
			cov.allShadowed = false
			if u.State != NATStateShadowed {
				cov.review = append(cov.review, "no verified first match on a forwarding path")
			}
		}
	}
}

// An overlapping later translation indicates that the candidate did not
// apply on this path, not that the later rule shadowed it.
func (e *Engine) natPrecedes(hit NATHit, u NATUse) bool {
	if e.fw.Semantics().NATOrder == firemon.NATOrderSingle || (u.Static == nil) == (hit.Static == nil) {
		return hit.Position+1 < u.Position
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
	case NATRolePool, NATRoleUnset:
	}
	return req
}

// lookupPathSpace checks the candidate's own selectors even when an earlier
// rule won first. DNAT compares the zone of the original destination. Separate
// post-routing SNAT instead compares the egress of the translated destination.
func (e *Engine) lookupPathSpace(u NATUse, p Path, r Request) (traffic.Region, bool) {
	if e.fw.Semantics().NATOrder == firemon.NATOrderSingle || u.Side == firemon.NATKindDestination {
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
	iface := e.egressFits(u.Egress, hop{vr: p.EgressVirtualRouter, zone: p.To, iface: p.Egress})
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
