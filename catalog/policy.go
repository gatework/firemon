package catalog

import (
	"fmt"
	"slices"

	"github.com/gatework/firemon"
)

func (b *builder) policies() error {
	b.securityRules()
	if len(b.cfg.NATRules)+len(b.cfg.StaticMappings) == 0 {
		return nil
	}
	// Compiled positions already account for separate tables, precedence and
	// the implicit reverse half of PAN-OS bidirectional rules.
	fw := b.firewall
	rules := make(map[ID]ID)
	for _, r := range fw.NATRules() {
		n := r.Spec()
		kind, detail := natTreatment(n)
		id := b.natID(kind, n.VirtualRouter, n.TableSide(), n.ID)
		key := id
		key.Kind = ""
		if _, exists := rules[key]; exists {
			return fmt.Errorf("catalog: duplicate rule in native NAT table %+v", id)
		}
		rules[key] = id
		b.add(Object{ID: id, DisplayName: n.Name, Description: n.Description, Disabled: n.Disabled, RuleNumber: r.RuleNumber(), NAT: &detail,
			Source: evidence(b.cfg.NATSource(n.VirtualRouter, n.TableSide(), n.ID), false), Values: slices.Concat(refValues(n.Source), refValues(n.Destination),
				refValues(n.TranslatedSource.Addresses), refValues(n.TranslatedDestination.Addresses), n.Services)})
		b.addresses(id, "source", n.Source)
		b.addresses(id, "destination", n.Destination)
		b.addresses(id, "translated-source", n.TranslatedSource.Addresses)
		b.addresses(id, "translated-destination", n.TranslatedDestination.Addresses)
		b.use(id, KindAddress, "interface-address", n.TranslatedSource.InterfaceAddressObject, n.TranslatedDestination.InterfaceAddressObject)
		b.use(id, KindInterface, "translated-source-interface", n.TranslatedSource.Interface)
		b.use(id, KindInterface, "translated-destination-interface", n.TranslatedDestination.Interface)
		b.use(id, KindInterface, "egress-interface", n.Egress)
		b.use(id, KindZone, "from-zone", n.From...)
		b.use(id, KindZone, "to-zone", n.To...)
		b.use(id, KindService, "service", n.Services...)
	}
	for _, m := range fw.StaticMappings() {
		spec := m.Spec()
		id := b.natID(KindStaticNAT, spec.VirtualRouter, firemon.NATKindUnset, spec.ID)
		key := id
		key.Kind = ""
		if native, exists := rules[key]; exists {
			if !spec.InboundOnly {
				return fmt.Errorf("catalog: duplicate rule in native NAT table %+v", id)
			}
			obj := b.index.objects[native]
			obj.NAT.Bidirectional = true
			id = native
		} else {
			b.add(Object{ID: id, DisplayName: spec.Name, Disabled: spec.Disabled, RuleNumber: m.RuleNumber(), NAT: &NAT{Source: "static", Destination: "static", Bidirectional: !spec.InboundOnly},
				Source: evidence(b.cfg.NATSource(spec.VirtualRouter, firemon.NATKindUnset, spec.ID), false),
				Values: refValues([]firemon.AddressRef{spec.Real, spec.Mapped})})
		}
		b.addresses(id, "real", []firemon.AddressRef{spec.Real})
		b.addresses(id, "mapped", []firemon.AddressRef{spec.Mapped})
		b.use(id, KindZone, "from-zone", spec.From...)
		b.use(id, KindZone, "to-zone", spec.Zones...)
	}
	return nil
}

func (b *builder) securityRules() {
	for i, r := range b.cfg.Rules {
		id := b.id(KindSecurityRule, r.ID)
		id.Table = "security"
		values := slices.Concat(refValues(r.Source), refValues(r.Destination), r.Services)
		values = append(values, r.Action.String())
		b.add(Object{ID: id, DisplayName: r.Name, Description: r.Description, Disabled: r.Disabled, RuleNumber: i + 1, Values: values,
			Source: evidence(b.cfg.Source[firemon.SourceKey(firemon.SourceRule, r.ID)], false)})
		b.addresses(id, "source", r.Source)
		b.addresses(id, "destination", r.Destination)
		b.use(id, KindService, "service", r.Services...)
		b.use(id, KindSchedule, "schedule", r.Schedule)
		b.use(id, KindZone, "from-zone", r.From...)
		b.use(id, KindZone, "to-zone", r.To...)
	}
}

func (b *builder) natID(kind Kind, vr string, side firemon.NATKind, name string) ID {
	id := b.id(kind, name)
	id.Table = "nat"
	if b.cfg.Semantics.NATOrder != firemon.NATOrderSingle {
		id.VirtualRouter = b.cfg.Semantics.NATTableRouter(vr)
		id.Table = side.String() + "-nat"
		if side == firemon.NATKindUnset {
			id.Table = "static-nat"
		}
	}
	return id
}

func natTreatment(r firemon.NATRuleSpec) (Kind, NAT) {
	src, dst := r.TranslatedSource, r.TranslatedDestination
	detail := NAT{Source: translation(src), Destination: translation(dst), TranslatedPort: dst.Port}
	hasSrc, hasDst := src.Mode > firemon.TranslationModeNone, dst.Mode > firemon.TranslationModeNone
	switch {
	case !hasSrc && !hasDst:
		if src.Mode == firemon.TranslationModeNone || dst.Mode == firemon.TranslationModeNone {
			return KindNATExemption, detail
		}
		return KindUnknownNAT, detail
	case hasSrc && !src.StaticIP || hasDst && !dst.StaticIP:
		return KindDynamicNAT, detail
	default:
		return KindStaticNAT, detail
	}
}

func translation(t firemon.Translation) string {
	switch {
	case t.Mode == firemon.TranslationModeUnset:
		return ""
	case t.Mode == firemon.TranslationModeNone:
		return "none"
	case t.Mode == firemon.TranslationModeInterface && t.PortTranslation:
		return "interface-pat"
	case t.Mode == firemon.TranslationModeInterface:
		return "interface"
	case t.PortTranslation:
		return "pat"
	case t.StaticIP:
		return "static"
	default:
		return "dynamic"
	}
}
