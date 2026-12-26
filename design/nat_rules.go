package design

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"strconv"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// natRule builds the rule (or mapping) and its placement.
func (p *Planner) natRule(n natPlan, cat *catalog, addr netip.Addr, reused bool) (NATOutcome, Change, error) {
	single := p.fw.Semantics().NATOrder == firemon.NATOrderSingle
	vr := cmp.Or(n.intent.VirtualRouter, p.fw.Semantics().DefaultVirtualRouter)
	var (
		r     firemon.NATRuleSpec
		match traffic.Space
		out   NATOutcome
		err   error
	)
	switch n.intent.NAT.Mode {
	case NATModeSource:
		r, match, out, err = p.sourceRule(n, cat, addr, reused, single)
	case NATModeDestination:
		r, match, out = p.destinationRule(n, cat, addr, reused, single, vr)
	case NATModeStatic:
		if single {
			return p.staticPAN(n, cat, addr, reused)
		}
		m := firemon.StaticMappingSpec{ID: p.nextStaticID(vr), VirtualRouter: vr, Real: inlineHost(mustHost(n.intent.Dst)), Mapped: inlineHost(addr)}
		return NATOutcome{Status: NATStatusAdded, Rule: m.ID, Address: addr.String(), Reused: reused}, AddStaticNAT{Mapping: m}, nil
	case NATModeUnset:
		err = fmt.Errorf("%w: no mode", errNATUnplanned)
	}
	if err != nil {
		return NATOutcome{}, nil, err
	}
	if !single {
		r.VirtualRouter = vr
	}
	r.Name = n.intent.Name
	r.ID = p.nextNATID(r, cat, single)
	r.Name = ""
	if single {
		r.Name = r.ID
	}
	out.Status, out.Rule = NATStatusAdded, r.ID
	out.Before = p.natPlacement(r, match, single)
	return out, AddNAT{Rule: r, Before: out.Before}, nil
}

// sourceRule builds a source NAT rule matching exactly the intent, on its
// egress, to addr or to the egress interface address.
func (p *Planner) sourceRule(n natPlan, cat *catalog, addr netip.Addr, reused, single bool) (firemon.NATRuleSpec, traffic.Space, NATOutcome, error) {
	path := n.paths[0]
	egress := cmp.Or(n.intent.NAT.Interface, path.Egress)
	if egress == "" {
		return firemon.NATRuleSpec{}, traffic.Space{}, NATOutcome{}, fmt.Errorf("%w: the egress interface is unknown; set it", errNATUnplanned)
	}
	name := "NAT_" + n.intent.Name
	r := firemon.NATRuleSpec{
		Source:      refs(cat.oneAddress(cat.addressNames(n.intent.Src), n.intent.Src, name+"_src")),
		Destination: refs(cat.oneAddress(cat.addressNames(n.intent.Dst), n.intent.Dst, name+"_dst")),
		Services:    cat.oneService(cat.serviceNames(n.intent.Service), n.intent.Service, name+"_svc"),
		Egress:      egress,
	}
	out := NATOutcome{Interface: egress}
	r.TranslatedSource = firemon.Translation{Mode: firemon.TranslationModeInterface, Interface: egress, PortTranslation: true}
	if addr.IsValid() {
		r.TranslatedSource = firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{inlineHost(addr)}, PortTranslation: true}
		out = NATOutcome{Address: addr.String(), Reused: reused}
	}
	if single {
		r.From, r.To, r.Egress = []string{path.From}, []string{path.To}, ""
	}
	return r, traffic.Space{Src: n.intent.Src, Dst: n.intent.Dst, Service: n.intent.Service}, out, nil
}

// destinationRule builds a destination NAT rule publishing the server at
// addr on the published service.
func (p *Planner) destinationRule(n natPlan, cat *catalog, addr netip.Addr, reused, single bool, vr string) (firemon.NATRuleSpec, traffic.Space, NATOutcome) {
	r := firemon.NATRuleSpec{
		Source:                refs(cat.oneAddress(cat.addressNames(n.intent.Src), n.intent.Src, "NAT_"+n.intent.Name+"_src")),
		Destination:           []firemon.AddressRef{inlineHost(addr)},
		Services:              cat.oneService(cat.serviceNames(n.service), n.service, "NAT_"+n.intent.Name+"_svc"),
		TranslatedDestination: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{inlineHost(mustHost(n.intent.Dst))}, StaticIP: !n.postRouting},
	}
	if n.intent.NAT.Port != 0 {
		r.TranslatedDestination.Port, _ = singlePort(n.intent.Service)
	}
	if single {
		// PAN-OS matches the original packet: the zone the public address
		// routes to, before translation.
		r.From, r.To = []string{n.paths[0].From}, []string{p.zoneOf(n.public, vr)}
	}
	match := traffic.Space{Src: n.intent.Src, Dst: n.public, Service: n.service}
	return r, match, NATOutcome{Address: addr.String(), Reused: reused}
}

// staticPAN builds a PAN-OS bi-directional static-ip rule: the server's
// outbound translation, whose reverse half publishes it.
func (p *Planner) staticPAN(n natPlan, cat *catalog, addr netip.Addr, reused bool) (NATOutcome, Change, error) {
	server := mustHost(n.intent.Dst)
	outside := n.paths[0].From
	r := firemon.NATRuleSpec{
		From: []string{p.zoneOf(n.intent.Dst, n.req.VirtualRouter)}, To: []string{outside},
		Source:           []firemon.AddressRef{inlineHost(server)},
		TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{inlineHost(addr)}, StaticIP: true},
	}
	r.Name = n.intent.Name
	r.ID = p.nextNATID(r, cat, true)
	r.Name = r.ID
	match := traffic.Space{Src: n.intent.Dst, Dst: traffic.AnyAddress(), Service: traffic.AnyService()}
	before := p.natPlacement(r, match, true)
	out := NATOutcome{Status: NATStatusAdded, Rule: r.ID, Before: before, Address: addr.String(), Reused: reused}
	return out, AddNAT{Rule: r, Before: before, Bidirectional: true}, nil
}

// natPlacement returns the first rule of the new rule's NAT list that may
// match some of its traffic: the new rule goes in front of it so that it
// matches first. Empty means the end of the list.
func (p *Planner) natPlacement(r firemon.NATRuleSpec, match traffic.Space, single bool) string {
	for _, e := range p.fw.NATRules() {
		spec := e.Spec()
		if spec.Disabled || !p.fw.Semantics().SameNATTable(spec, r) {
			continue // disabled rules match nothing
		}
		if spec.Egress != "" && r.Egress != "" && spec.Egress != r.Egress {
			continue
		}
		if single && !zonesMeet(spec.From, r.From) {
			continue
		}
		if e.Bound().Overlaps(match) {
			return spec.ID
		}
	}
	return ""
}

func zonesMeet(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return true
	}
	return slices.ContainsFunc(a, func(z string) bool { return slices.Contains(b, z) })
}

// nextNATID returns a free identifier: the next number of the rule's NAT
// list on vendors with numeric IDs, a unique name otherwise.
func (p *Planner) nextNATID(r firemon.NATRuleSpec, cat *catalog, single bool) string {
	if !p.fw.Semantics().NumericRuleIDs || single {
		var base string
		switch {
		case r.TranslatedDestination.Mode == firemon.TranslationModeAddress && len(r.TranslatedDestination.Addresses) == 1:
			base = "DNAT_" + r.TranslatedDestination.Addresses[0].Entry.Prefix.Addr().String()
			if r.TranslatedDestination.Port != 0 {
				base += "-" + strconv.Itoa(int(r.TranslatedDestination.Port))
			}
		case len(r.To) == 1:
			base = "To_" + r.To[0]
		default:
			base = "SNAT"
		}
		if r.Name != "" {
			base += "_" + r.Name
		}
		return cat.unique(base)
	}
	highest := 0
	for _, e := range p.fw.NATRules() {
		if !p.fw.Semantics().SameNATTable(e.Spec(), r) {
			continue
		}
		if v, err := strconv.Atoi(e.Spec().ID); err == nil {
			highest = max(highest, v)
		}
	}
	return strconv.Itoa(highest + 1)
}

func (p *Planner) nextStaticID(vr string) string {
	highest := 0
	for _, m := range p.fw.StaticMappings() {
		if p.fw.Semantics().NATTableRouter(m.Spec().VirtualRouter) != vr {
			continue
		}
		if v, err := strconv.Atoi(m.Spec().ID); err == nil {
			highest = max(highest, v)
		}
	}
	return strconv.Itoa(highest + 1)
}
