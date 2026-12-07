package migrate

import (
	"cmp"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/traffic"
)

// nat translates NAT in order. StoneOS keeps destination and source NAT
// in separate lists that both apply to a flow; PAN-OS keeps one list where
// the first matching rule decides both translations. Translating between
// them keeps each list's order, puts destination NAT first, and states
// where a flow could meet a rule of each kind.
func (tr *translator) nat() {
	if len(tr.src.NATRules)+len(tr.src.StaticMappings) == 0 {
		return
	}
	tr.routers = tr.fw.VirtualRouters()
	var dnat, snat []firemon.NATRuleSpec
	reverse := make(map[string]firemon.StaticMappingSpec)
	for _, m := range tr.src.StaticMappings {
		if m.InboundOnly {
			reverse[m.ID] = m
		}
	}
	for _, n := range tr.src.NATRules {
		if m, ok := reverse[n.ID]; ok && tr.t.Semantics.NATOrder == firemon.NATOrderSeparate {
			// The two source records describe one bidirectional rule.
			// A target one-to-one mapping cannot carry these restrictions.
			reason := ""
			switch {
			case len(n.From)+len(n.To)+len(n.Destination)+len(n.Services)+len(n.Conditions) > 0 ||
				n.Egress != "" || n.TranslatedDestination.Mode != firemon.TranslationModeUnset:
				reason = "the target bidirectional mapping cannot preserve the original zone, match or translation constraints"
			case len(tr.src.NATRules) > 1:
				reason = "the separate static NAT table cannot prove the source rule's precedence among the other NAT rules"
			}
			tr.staticNAT(m, n.ID, reason)
			delete(reverse, n.ID)
			continue
		}
		d, s := n.TranslatedDestination.Mode, n.TranslatedSource.Mode
		translatesDst := d == firemon.TranslationModeAddress
		translatesSrc := s == firemon.TranslationModeAddress || s == firemon.TranslationModeInterface
		switch {
		case translatesDst && translatesSrc && tr.t.Semantics.NATOrder == firemon.NATOrderSeparate:
			dn, sn := n, n
			dn.TranslatedSource, sn.TranslatedDestination = firemon.Translation{}, firemon.Translation{}
			dnat, snat = append(dnat, dn), append(snat, sn)
		case translatesDst:
			dnat = append(dnat, n)
		default:
			snat = append(snat, n)
		}
	}
	both := len(dnat) > 0 && len(snat) > 0
	firstStatic := tr.src.Semantics.StaticNATFirst && tr.t.Semantics.NATOrder == firemon.NATOrderSingle
	if firstStatic {
		tr.staticMappings(reverse)
	}
	for _, n := range dnat {
		tr.dynamicNAT(n, both)
	}
	if !firstStatic {
		tr.staticMappings(reverse)
	}
	for _, n := range snat {
		tr.dynamicNAT(n, both)
	}
}

func (tr *translator) staticMappings(reverse map[string]firemon.StaticMappingSpec) {
	for _, m := range tr.src.StaticMappings {
		if !m.InboundOnly {
			tr.staticNAT(m, "static "+m.ID, "")
		} else if _, ok := reverse[m.ID]; ok {
			tr.natItem(m.ID, m.Disabled, FidelityUntranslatable, "the inbound mapping has no corresponding translated outbound rule")
		}
	}
}

func (tr *translator) dynamicNAT(n firemon.NATRuleSpec, both bool) {
	if tr.managementPort(n.Egress) || tr.managementPort(n.TranslatedSource.Interface) || tr.managementPort(n.TranslatedDestination.Interface) {
		tr.natItem(n.ID, n.Disabled, FidelityUntranslatable, "the translation uses the out-of-band management port")
		return
	}
	res := ruleResult{fidelity: FidelityExact}
	out := firemon.NATRuleSpec{
		Name: n.Name, Description: n.Description, From: tr.zones(n.From), To: tr.zones(n.To), Disabled: n.Disabled,
		VirtualRouter: tr.vr(n.VirtualRouter),
	}
	tr.scopeNAT(n, &out, &res)
	if n.Egress != "" {
		out.Egress = tr.iface(n.Egress)
		if tr.caps.NATZones && len(out.To) == 0 {
			out.To = tr.zoneOfInterface(n.Egress)
		}
	}
	out.Source = tr.single(tr.operands(&res, n.Source, false, nil, "source", n.ID), "nat-"+n.ID+"-src")
	out.Destination = tr.single(tr.operands(&res, n.Destination, false, nil, "destination", n.ID), "nat-"+n.ID+"-dst")
	for _, s := range n.Services {
		if set, ok := tr.fw.Service(s); ok && set.IsAny() {
			out.Services = nil
			break
		}
		name, why, ok := tr.serviceName(s)
		if !ok {
			res.untranslatable("service " + s + ": " + why)
			continue
		}
		out.Services = append(out.Services, name)
	}
	out.Services = tr.singleService(out.Services, "nat-"+n.ID+"-svc")
	out.TranslatedSource = tr.translation(&res, n.TranslatedSource)
	out.TranslatedDestination = tr.translation(&res, n.TranslatedDestination)
	for _, u := range firemon.Criteria(n.Conditions) {
		res.untranslatable("criterion not translated: " + u)
	}
	if both && tr.src.Semantics.NATOrder != tr.t.Semantics.NATOrder {
		res.approximate("NAT lists differ: a flow matching destination and source NAT rules is translated by both on StoneOS and by the first only on PAN-OS")
	}
	if res.fidelity == FidelityUntranslatable {
		out.Disabled = true
		out.Description = "[migrate] " + out.Description
	}
	out.ID = tr.natID(n, out.TableSide())
	if !tr.t.Semantics.NumericRuleIDs {
		out.Name = out.ID
	}
	if tr.t.Semantics.NATOrder == firemon.NATOrderSingle {
		out.Precedence = len(tr.out.NATRules) + 1
	}
	tr.out.NATRules = append(tr.out.NATRules, out)
	tr.changes.nat = append(tr.changes.nat, design.AddNAT{Rule: out})
	tr.natItem(n.ID, n.Disabled, res.fidelity, joinNotes(res.notes), out.ID)
}

// scopeNAT converts between zone and routing-table boundaries. Where the
// target cannot address the same ingress traffic, keep the rule disabled.
func (tr *translator) scopeNAT(n firemon.NATRuleSpec, out *firemon.NATRuleSpec, res *ruleResult) {
	if !tr.caps.NATZones && len(n.From)+len(n.To) > 0 {
		out.From, out.To = nil, nil
		if vr, ok := tr.routerForZones(n.From); ok && len(n.To) == 0 && n.VirtualRouter == "" {
			out.VirtualRouter = vr
			return
		}
		res.untranslatable("the target NAT rule cannot preserve source and destination zone restrictions")
	}
	switch {
	case tr.t.Semantics.NATOrder == firemon.NATOrderSingle:
		out.VirtualRouter = ""
		if tr.needsNATZones(n.VirtualRouter) {
			if zones, ok := tr.natIngressZones(n.VirtualRouter, n.From); ok && tr.caps.NATZones {
				out.From = zones
			} else {
				res.untranslatable("the target cannot isolate every ingress of source virtual router " + n.VirtualRouter)
			}
		}
	case n.VirtualRouter == "":
		vr, ok := tr.globalNATRouter()
		out.VirtualRouter = vr
		if !ok {
			res.untranslatable("the source NAT spans multiple target routing tables")
		}
	}
}

// needsNATZones reports when making a per-table NAT global could expose another routing context.
func (tr *translator) needsNATZones(vr string) bool {
	return vr != "" && (vr != tr.src.Semantics.DefaultVirtualRouter || len(tr.routers) > 1)
}

// natIngressZones finds the zones that uniquely identify the physical inputs of vr on the target.
// An unattached or shared zone cannot prove a scoped NAT. Address overlap alone says nothing about its routing table.
func (tr *translator) natIngressZones(vr string, from []string) ([]string, bool) {
	var zones, outside []string
	for _, in := range tr.src.Interfaces {
		if in.Management || in.Zone == "" && len(in.Addresses) == 0 {
			continue
		}
		z := tr.zone(in.Zone)
		if cmp.Or(in.VirtualRouter, tr.src.Semantics.DefaultVirtualRouter) != vr {
			outside = append(outside, z)
			continue
		}
		if len(from) != 0 && !slices.Contains(from, in.Zone) {
			continue
		}
		zone, exists := tr.fw.Zone(in.Zone)
		if !exists || zone.Mode != firemon.ZoneModeLayer3 || z == "" {
			return nil, false
		}
		if !slices.Contains(zones, z) {
			zones = append(zones, z)
		}
	}
	return zones, len(zones) > 0 && !slices.ContainsFunc(zones, func(z string) bool { return slices.Contains(outside, z) })
}

// routerForZones proves that a source-zone list selects every physical ingress of
// one target table and no others. Moving it into that table preserves the match.
func (tr *translator) routerForZones(from []string) (string, bool) {
	if len(from) == 0 || len(tr.zoneAliases) != 0 {
		return "", false
	}
	first, ok := tr.fw.Zone(from[0])
	if !ok || first.VirtualRouter == "" {
		return "", false
	}
	vr := first.VirtualRouter
	all, ok := tr.natIngressZones(vr, nil)
	if !ok || !slices.Equal(sortedZones(all), sortedZones(tr.zones(from))) {
		return "", false
	}
	target := tr.vr(vr)
	if slices.ContainsFunc(tr.routers, func(other string) bool { return other != vr && tr.vr(other) == target }) {
		return "", false
	}
	return target, true
}

func sortedZones(zones []string) []string {
	slices.Sort(zones)
	return slices.Compact(zones)
}

// globalNATRouter gives the one target table on which a global source rule can be represented.
func (tr *translator) globalNATRouter() (string, bool) {
	routers := tr.routers
	if len(routers) == 0 {
		return tr.t.Semantics.DefaultVirtualRouter, true
	}
	vr := tr.vr(cmp.Or(routers[0], tr.src.Semantics.DefaultVirtualRouter))
	return vr, !slices.ContainsFunc(routers[1:], func(name string) bool {
		return tr.vr(cmp.Or(name, tr.src.Semantics.DefaultVirtualRouter)) != vr
	})
}

func (tr *translator) natItem(source string, disabled bool, fidelity Fidelity, reason string, targets ...string) {
	tr.item(ItemKindNAT, source, fidelity, reason, targets...)
	if !disabled && fidelity != FidelityExact {
		tr.requireReview(ReviewNAT, ItemKindNAT, source, reason)
	}
	if !disabled && fidelity == FidelityUntranslatable && !slices.Contains(tr.disabledNATs, source) {
		tr.disabledNATs = append(tr.disabledNATs, source)
	}
}

// staticNAT translates a one-to-one mapping: StoneOS bnatrule, PAN-OS a
// bi-directional static-ip rule.
func (tr *translator) staticNAT(m firemon.StaticMappingSpec, source, unsupported string) {
	res := ruleResult{fidelity: FidelityExact}
	wasDisabled := m.Disabled
	vr := tr.vr(cmpVR(m.VirtualRouter, tr.src.Semantics.DefaultVirtualRouter))
	if tr.t.Semantics.NATOrder == firemon.NATOrderSingle && tr.needsNATZones(m.VirtualRouter) {
		res.untranslatable("the target cannot isolate both directions of this bidirectional NAT in source virtual router " + m.VirtualRouter)
		m.Disabled = true
	} else if tr.t.Semantics.NATOrder == firemon.NATOrderSeparate && m.VirtualRouter == "" {
		var ok bool
		if vr, ok = tr.globalNATRouter(); !ok {
			res.untranslatable("the source bidirectional NAT spans multiple target routing tables")
			m.Disabled = true
		}
	}
	if unsupported != "" {
		res.untranslatable(unsupported)
		m.Disabled = true
	}
	inside, mapped := []firemon.AddressRef{m.Real}, []firemon.AddressRef{m.Mapped}
	if !tr.familyDifference(inside).IsEmpty() || !tr.familyDifference(mapped).IsEmpty() {
		res.untranslatable("the bidirectional mapping has different IPv4 selector scope on the target")
		m.Disabled = true
	}
	realRef := tr.addressOperands(&res, inside)
	mappedRef := tr.addressOperands(&res, mapped)
	if len(realRef) != 1 || len(mappedRef) != 1 {
		tr.natItem(source, wasDisabled, FidelityUntranslatable, "the mapping's addresses cannot be translated")
		return
	}
	if tr.t.Semantics.NATOrder == firemon.NATOrderSingle {
		r := firemon.NATRuleSpec{
			From: tr.zones(m.From), To: tr.zones(m.Zones), Source: realRef, Disabled: m.Disabled,
			TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: mappedRef},
		}
		r.ID = tr.names.fresh(nsNAT, "static-"+m.ID)
		r.Name = r.ID
		r.Precedence = len(tr.out.NATRules) + 1
		tr.out.NATRules = append(tr.out.NATRules, r)
		tr.out.StaticMappings = append(tr.out.StaticMappings, firemon.StaticMappingSpec{ID: r.ID, Name: r.ID, Real: realRef[0], Mapped: mappedRef[0], Zones: r.To, Disabled: r.Disabled, InboundOnly: true, Precedence: len(tr.out.NATRules)})
		tr.changes.nat = append(tr.changes.nat, design.AddNAT{Rule: r, Bidirectional: true})
		tr.natItem(source, wasDisabled, res.fidelity, joinNotes(res.notes), r.ID)
		return
	}
	out := firemon.StaticMappingSpec{ID: tr.staticID(), VirtualRouter: vr, Real: realRef[0], Mapped: mappedRef[0], Disabled: m.Disabled}
	tr.out.StaticMappings = append(tr.out.StaticMappings, out)
	tr.changes.nat = append(tr.changes.nat, design.AddStaticNAT{Mapping: out})
	tr.natItem(source, wasDisabled, res.fidelity, joinNotes(res.notes), out.ID)
}

// translation maps a translated address or interface.
func (tr *translator) translation(res *ruleResult, t firemon.Translation) firemon.Translation {
	out := t
	out.InterfaceAddressObject = "" // the target translation uses the resolved host
	switch t.Mode {
	case firemon.TranslationModeInterface:
		out.Interface = tr.iface(t.Interface)
	case firemon.TranslationModeAddress:
		out.Addresses = tr.single(tr.addressOperands(res, t.Addresses), "nat-translated")
	case firemon.TranslationModeUnset, firemon.TranslationModeNone:
	}
	return out
}

// natID numbers StoneOS NAT rules per list, names PAN-OS ones.
func (tr *translator) natID(n firemon.NATRuleSpec, side firemon.NATKind) string {
	if !tr.t.Semantics.NumericRuleIDs {
		return tr.names.fresh(nsNAT, cmpVR(n.Name, "nat-"+n.ID))
	}
	count := 0
	for _, o := range tr.out.NATRules {
		if o.TableSide() == side {
			count++
		}
	}
	return strconv.Itoa(count + 1)
}

func (tr *translator) staticID() string { return strconv.Itoa(len(tr.out.StaticMappings) + 1) }

// zoneOfInterface returns the target zone of a source interface.
func (tr *translator) zoneOfInterface(name string) []string {
	for _, i := range tr.src.Interfaces {
		if i.Name == name && i.Zone != "" {
			return []string{tr.zone(i.Zone)}
		}
	}
	return nil
}

func cmpVR(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func joinNotes(notes []string) string { return strings.Join(notes, "; ") }

// destinationChange bounds the packets before and after destination NAT.
// Rules retain exact fidelity across policy address stages only if those
// packets have the same membership on both sides of the translation.
type destinationChange struct {
	before, after traffic.Space
	rewritesPort  bool
}

func (tr *translator) destinationChanges() []destinationChange {
	if tr.src.Semantics.PolicyDestination == tr.t.Semantics.PolicyDestination {
		return nil
	}
	var changes []destinationChange
	for _, n := range tr.fw.NATRulesFor(firemon.NATKindDestination) {
		dst := n.Translation(firemon.NATKindDestination)
		if n.Spec().Disabled || dst.Mode != firemon.TranslationModeAddress {
			continue
		}
		before := n.Bound()
		after := before
		after.Dst = n.Translated(firemon.NATKindDestination)
		if !n.Decidable() {
			after.Dst = traffic.AnyAddress()
		}
		if dst.Port != 0 {
			after.Service = before.Service.WithDestinationPort(dst.Port)
		}
		changes = append(changes, destinationChange{before: before, after: after, rewritesPort: dst.Port != 0})
	}
	for _, m := range tr.fw.StaticMappings() {
		if m.Spec().Disabled {
			continue
		}
		before := traffic.Space{Src: traffic.AnyAddress(), Dst: m.Mapped(), Service: traffic.AnyService()}
		after := before
		after.Dst = m.Real()
		if !m.Decidable() {
			before.Dst, after.Dst = traffic.AnyAddress(), traffic.AnyAddress()
		}
		changes = append(changes, destinationChange{before: before, after: after})
	}
	return changes
}

func (d destinationChange) affects(match traffic.Space) bool {
	if !match.Overlaps(d.before) && !match.Overlaps(d.after) {
		return false
	}
	return !match.Dst.ContainsSet(d.before.Dst) || !match.Dst.ContainsSet(d.after.Dst) ||
		(d.rewritesPort && (!match.Service.ContainsSet(d.before.Service) || !match.Service.ContainsSet(d.after.Service)))
}

// single groups several address operands into one object on targets
// whose NAT rules take one operand (StoneOS).
func (tr *translator) single(refs []firemon.AddressRef, base string) []firemon.AddressRef {
	if len(refs) <= 1 || !tr.t.Semantics.NumericRuleIDs {
		return refs
	}
	g := firemon.AddressGroup{Name: tr.names.fresh(nsAddress, base)}
	var entries []firemon.AddressEntry
	for _, r := range refs {
		if r.IsInline() {
			entries = append(entries, r.Entry)
		} else {
			g.Members = append(g.Members, r.Name)
		}
	}
	if len(entries) > 0 && len(g.Members) == 0 {
		a := firemon.Address{Name: g.Name, Entries: entries}
		tr.out.Addresses = append(tr.out.Addresses, a)
		tr.changes.addresses = append(tr.changes.addresses, design.AddAddress{Address: a})
		return []firemon.AddressRef{firemon.NamedAddress(a.Name)}
	}
	g.Entries = entries
	tr.out.AddressGroups = append(tr.out.AddressGroups, g)
	tr.changes.groups = append(tr.changes.groups, design.AddAddressGroup{Group: g})
	return []firemon.AddressRef{firemon.NamedAddress(g.Name)}
}

// singleService groups several services into one on StoneOS NAT rules.
func (tr *translator) singleService(names []string, base string) []string {
	if len(names) <= 1 || !tr.t.Semantics.NumericRuleIDs {
		return names
	}
	g := firemon.ServiceGroup{Name: tr.names.fresh(nsService, base), Members: names}
	tr.out.ServiceGroups = append(tr.out.ServiceGroups, g)
	tr.changes.svcGroups = append(tr.changes.svcGroups, design.AddServiceGroup{Group: g})
	return []string{g.Name}
}
