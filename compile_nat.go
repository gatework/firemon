package firemon

import (
	"cmp"
	"slices"

	"github.com/gatework/firemon/traffic"
)

func (fw *Firewall) compileNAT(res *resolver) {
	for _, spec := range fw.cfg.NATRules {
		if fw.Semantics().NATOrder == NATOrderSeparate {
			spec.VirtualRouter = fw.Semantics().NATTableRouter(spec.VirtualRouter)
		}
		n := &NATRule{spec: spec}
		src, dst := res.selector(spec.Source), res.selector(spec.Destination)
		svc := res.serviceList(spec.Services)
		n.match = traffic.Space{Src: src.set, Dst: dst.set, Service: svc.set}
		n.bound = n.match
		if !src.exact() {
			n.bound.Src = traffic.AnyAddress()
		}
		if !dst.exact() {
			n.bound.Dst = traffic.AnyAddress()
		}
		if !svc.exact() {
			n.bound.Service = traffic.AnyService()
		}
		n.issues = slices.Concat(src.allProblems(), dst.allProblems(), svc.allProblems(), Criteria(spec.Conditions))
		n.src, n.issues = fw.translation(res, spec.TranslatedSource, n.issues)
		n.dst, n.issues = fw.translation(res, spec.TranslatedDestination, n.issues)
		if spec.TranslatedSource.StaticIP {
			n.srcMap, n.issues = staticTranslation(res.operands(spec.Source).set, n.src, n.issues)
		}
		if spec.TranslatedDestination.StaticIP {
			if _, host := n.dst.Single(); !host && !n.dst.IsEmpty() {
				n.dstMap, n.issues = staticTranslation(n.dst, res.operands(spec.Destination).set, n.issues)
			}
		}
		if spec.TranslatedSource.Mode == TranslationModeUnset && spec.TranslatedDestination.Mode == TranslationModeUnset {
			n.issues = append(n.issues, "no translation")
		}
		for _, reason := range n.issues {
			fw.issue("nat "+spec.ID, reason)
		}
		fw.nat = append(fw.nat, n)
	}
	for _, spec := range fw.cfg.StaticMappings {
		if fw.Semantics().NATOrder == NATOrderSeparate {
			spec.VirtualRouter = fw.Semantics().NATTableRouter(spec.VirtualRouter)
		}
		inside, outside := res.operands([]AddressRef{spec.Real}), res.operands([]AddressRef{spec.Mapped})
		m := &StaticMapping{spec: spec, real: inside.set, mapped: outside.set,
			realUnknown: !inside.exact(), mappedUnknown: !outside.exact(), issues: slices.Concat(inside.allProblems(), outside.allProblems())}
		if m.Decidable() && !sameSize(m.real, m.mapped) {
			m.issues = append(m.issues, "real and mapped addresses differ in size or are not contiguous")
		}
		for _, reason := range m.issues {
			fw.issue("static nat "+spec.ID, reason)
		}
		fw.statics = append(fw.statics, m)
	}
	fw.numberNATRules()
}

func staticTranslation(internal, mapped traffic.AddressSet, issues []string) (*StaticMapping, []string) {
	if !sameSize(internal, mapped) {
		return nil, append(issues, "real and mapped addresses differ in size or are not contiguous")
	}
	return &StaticMapping{real: internal, mapped: mapped}, issues
}

// numberNATRules gives each mapping its physical position, including disabled
// rules. Separate tables restart for each router and kind of NAT.
func (fw *Firewall) numberNATRules() {
	if fw.Semantics().NATOrder == NATOrderSingle {
		fw.numberSingleNATList()
		return
	}
	type table struct {
		router string
		side   NATKind // unset is the static table
	}
	counts := make(map[table]int)
	for _, n := range fw.nat {
		key := table{fw.Semantics().NATTableRouter(n.spec.VirtualRouter), n.spec.TableSide()}
		n.ruleIndex = counts[key]
		counts[key]++
	}
	for _, m := range fw.statics {
		key := table{fw.Semantics().NATTableRouter(m.spec.VirtualRouter), NATKindUnset}
		m.ruleIndex = counts[key]
		counts[key]++
	}
}

func (fw *Firewall) numberSingleNATList() {
	type row struct {
		precedence int
		ruleIndex  *int
		reverse    *int
	}
	rows := make([]row, 0, len(fw.nat)+len(fw.statics))
	byID := make(map[string]int, len(fw.nat))
	for _, n := range fw.nat {
		byID[n.spec.ID] = len(rows)
		rows = append(rows, row{precedence: n.spec.Precedence, ruleIndex: &n.ruleIndex})
	}
	for _, m := range fw.statics {
		// PAN-OS exposes the reverse translation of a bidirectional rule
		// at the very same position as its outbound declaration.
		if i, ok := byID[m.spec.ID]; m.spec.InboundOnly && ok && m.spec.Precedence == rows[i].precedence {
			rows[i].reverse = &m.ruleIndex
			continue
		}
		rows = append(rows, row{precedence: m.spec.Precedence, ruleIndex: &m.ruleIndex})
	}
	slices.SortStableFunc(rows, func(a, b row) int { return cmp.Compare(a.precedence, b.precedence) })
	for i, row := range rows {
		*row.ruleIndex = i
		if row.reverse != nil {
			*row.reverse = i
		}
	}
}

func (fw *Firewall) translation(res *resolver, t Translation, issues []string) (traffic.AddressSet, []string) {
	switch t.Mode {
	case TranslationModeNone:
		return traffic.AddressSet{}, issues
	case TranslationModeAddress:
		r := res.operands(t.Addresses)
		return r.set, append(issues, r.allProblems()...)
	case TranslationModeInterface:
		if t.Interface == "" {
			return traffic.AddressSet{}, issues // the egress interface, known only per packet
		}
		out := fw.interfaces[t.Interface].HostAddresses()
		if out.IsEmpty() {
			issues = append(issues, "interface "+quote(t.Interface)+" has no address")
		}
		return out, issues
	case TranslationModeUnset:
		return traffic.AddressSet{}, issues
	default:
		return traffic.AddressSet{}, append(issues, "unknown translation mode")
	}
}
