package migrate

import (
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
	var dnat, snat []firemon.DynamicNAT
	reverse := make(map[string]firemon.StaticNAT)
	for _, m := range tr.src.StaticNATs {
		if m.InboundOnly {
			reverse[m.ID] = m
		}
	}
	for _, n := range tr.src.DynamicNATs {
		if m, ok := reverse[n.ID]; ok && tr.t.Semantics.NATOrder == firemon.NATOrderSeparate {
			// The two source records describe one bidirectional rule.
			// A target one-to-one mapping cannot carry these restrictions.
			reason := ""
			switch {
			case len(n.From)+len(n.To)+len(n.Destination)+len(n.Services)+len(n.Conditions) > 0 ||
				n.Egress != "" || n.TranslatedDestination.Mode != firemon.TranslationModeUnset:
				reason = "the target bidirectional mapping cannot preserve the original zone, match or translation constraints"
			case len(tr.src.DynamicNATs) > 1:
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

func (tr *translator) staticMappings(reverse map[string]firemon.StaticNAT) {
	for _, m := range tr.src.StaticNATs {
		if !m.InboundOnly {
			tr.staticNAT(m, "static "+m.ID, "")
		} else if _, ok := reverse[m.ID]; ok {
			tr.item(ItemKindNAT, m.ID, FidelityUntranslatable, "the inbound mapping has no corresponding translated outbound rule")
		}
	}
}

func (tr *translator) dynamicNAT(n firemon.DynamicNAT, both bool) {
	if tr.managementPort(n.Egress) || tr.managementPort(n.TranslatedSource.Interface) || tr.managementPort(n.TranslatedDestination.Interface) {
		tr.item(ItemKindNAT, n.ID, FidelityUntranslatable, "the translation uses the out-of-band management port")
		return
	}
	res := ruleResult{fidelity: FidelityExact}
	out := firemon.DynamicNAT{
		Name: n.Name, Description: n.Description, From: tr.zones(n.From), To: tr.zones(n.To), Disabled: n.Disabled,
		VirtualRouter: tr.vr(n.VirtualRouter),
	}
	if !tr.caps.NATZones && len(n.From)+len(n.To) > 0 {
		res.untranslatable("the target NAT rule cannot preserve source and destination zone restrictions")
		out.From, out.To = nil, nil
	}
	if tr.t.Semantics.NATOrder == firemon.NATOrderSingle {
		out.VirtualRouter = ""
	}
	if n.Egress != "" {
		out.Egress = tr.iface(n.Egress)
		if len(out.To) == 0 {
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
	out.ID = tr.natID(n, design.NATSide(out))
	if !tr.t.Semantics.NumericRuleIDs {
		out.Name = out.ID
	}
	if tr.t.Semantics.NATOrder == firemon.NATOrderSingle {
		out.Precedence = len(tr.out.DynamicNATs) + 1
	}
	tr.out.DynamicNATs = append(tr.out.DynamicNATs, out)
	tr.changes.nat = append(tr.changes.nat, design.AddNAT{Rule: out})
	tr.item(ItemKindNAT, n.ID, res.fidelity, joinNotes(res.notes), out.ID)
}

// staticNAT translates a one-to-one mapping: StoneOS bnatrule, PAN-OS a
// bi-directional static-ip rule.
func (tr *translator) staticNAT(m firemon.StaticNAT, source, unsupported string) {
	res := ruleResult{fidelity: FidelityExact}
	if unsupported != "" {
		res.untranslatable(unsupported)
		m.Disabled = true
	}
	realRef := tr.operands(&res, []firemon.AddressRef{m.Real}, false, nil, "real", m.ID)
	mappedRef := tr.operands(&res, []firemon.AddressRef{m.Mapped}, false, nil, "mapped", m.ID)
	if len(realRef) != 1 || len(mappedRef) != 1 {
		tr.item(ItemKindNAT, source, FidelityUntranslatable, "the mapping's addresses cannot be translated")
		return
	}
	if tr.t.Semantics.NATOrder == firemon.NATOrderSingle {
		r := firemon.DynamicNAT{
			From: tr.zones(m.From), To: tr.zones(m.Zones), Source: realRef, Disabled: m.Disabled,
			TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: mappedRef},
		}
		r.ID = tr.names.fresh(nsNAT, "static-"+m.ID)
		r.Name = r.ID
		r.Precedence = len(tr.out.DynamicNATs) + 1
		tr.out.DynamicNATs = append(tr.out.DynamicNATs, r)
		tr.out.StaticNATs = append(tr.out.StaticNATs, firemon.StaticNAT{ID: r.ID, Name: r.ID, Real: realRef[0], Mapped: mappedRef[0], Zones: r.To, Disabled: r.Disabled, InboundOnly: true, Precedence: len(tr.out.DynamicNATs)})
		tr.changes.nat = append(tr.changes.nat, design.AddNAT{Rule: r, Bidirectional: true})
		tr.item(ItemKindNAT, source, res.fidelity, joinNotes(res.notes), r.ID)
		return
	}
	out := firemon.StaticNAT{ID: tr.staticID(), VirtualRouter: tr.vr(cmpVR(m.VirtualRouter, tr.src.Semantics.DefaultVirtualRouter)), Real: realRef[0], Mapped: mappedRef[0], Disabled: m.Disabled}
	tr.out.StaticNATs = append(tr.out.StaticNATs, out)
	tr.changes.nat = append(tr.changes.nat, design.AddStaticNAT{Mapping: out})
	tr.item(ItemKindNAT, source, res.fidelity, joinNotes(res.notes), out.ID)
}

// translation maps a translated address or interface.
func (tr *translator) translation(res *ruleResult, t firemon.Translation) firemon.Translation {
	out := t
	switch t.Mode {
	case firemon.TranslationModeInterface:
		out.Interface = tr.iface(t.Interface)
	case firemon.TranslationModeAddress:
		out.Addresses = tr.single(tr.operands(res, t.Addresses, false, nil, "translated address", ""), "nat-translated")
	case firemon.TranslationModeUnset, firemon.TranslationModeNone:
	}
	return out
}

// natID numbers StoneOS NAT rules per list, names PAN-OS ones.
func (tr *translator) natID(n firemon.DynamicNAT, side firemon.NATKind) string {
	if !tr.t.Semantics.NumericRuleIDs {
		return tr.names.fresh(nsNAT, cmpVR(n.Name, "nat-"+n.ID))
	}
	count := 0
	for _, o := range tr.out.DynamicNATs {
		if design.NATSide(o) == side {
			count++
		}
	}
	return strconv.Itoa(count + 1)
}

func (tr *translator) staticID() string { return strconv.Itoa(len(tr.out.StaticNATs) + 1) }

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
	for _, m := range tr.fw.StaticNATs() {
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
