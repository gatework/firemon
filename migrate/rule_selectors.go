package migrate

import (
	"slices"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/traffic"
)

// operands translates one address side. Negation the target lacks becomes
// an object of the complement, taken from the compiled source rule.
func (tr *translator) operands(res *ruleResult, refs []firemon.AddressRef, negate bool, compiled *firemon.SecurityRule, side, ruleID string) []firemon.AddressRef {
	if negate && !tr.caps.NegateAddresses {
		if compiled == nil || !compiled.Decidable() {
			res.untranslatable("negated " + side + " cannot be resolved exactly")
			return nil
		}
		set := compiled.Match().Src
		if side == "destination" {
			set = compiled.Match().Dst
		}
		name := tr.names.fresh(nsAddress, "NOT_"+ruleID+"_"+side)
		a := firemon.Address{Name: name, Description: "complement of the negated " + side + " of rule " + ruleID, Entries: entriesOf(set)}
		tr.out.Addresses = append(tr.out.Addresses, a)
		tr.changes.addresses = append(tr.changes.addresses, design.AddAddress{Address: a})
		res.notes = append(res.notes, "negated "+side+" written as its complement "+name)
		return []firemon.AddressRef{firemon.NamedAddress(name)}
	}
	out := tr.addressOperands(res, refs)
	if extra := tr.familyDifference(refs); !extra.IsEmpty() {
		if tr.t.Semantics.IPv4InIPv6Selectors {
			res.untranslatable("the target IPv6 " + side + " selector would also match IPv4 addresses outside its source scope")
		} else if len(out) > 0 {
			for _, entry := range entriesOf(extra) {
				out = append(out, firemon.InlineAddress(entry))
			}
		}
	}
	return out
}

// familyDifference is the IPv4 portion that the same literal selectors match
// on only one platform. Endpoint values used for translations stay literal.
func (tr *translator) familyDifference(refs []firemon.AddressRef) traffic.AddressSet {
	if tr.src.Semantics.IPv4InIPv6Selectors == tr.t.Semantics.IPv4InIPv6Selectors || len(refs) == 0 {
		return traffic.AddressSet{}
	}
	var operands []traffic.AddressSet
	for _, ref := range refs {
		var addr traffic.AddressSet
		if ref.IsInline() {
			addr, _ = ref.Entry.Set()
		} else {
			addr, _ = tr.fw.Address(ref.Name)
		}
		operands = append(operands, addr)
	}
	literal := traffic.UnionAll(operands...)
	sem := tr.src.Semantics
	if tr.t.Semantics.IPv4InIPv6Selectors {
		sem = tr.t.Semantics
	}
	return sem.PolicyAddresses(literal).Subtract(literal)
}

func (tr *translator) addressOperands(res *ruleResult, refs []firemon.AddressRef) []firemon.AddressRef {
	var out []firemon.AddressRef
	for _, ref := range refs {
		switch {
		case ref.IsInline() && ref.Entry.Kind == firemon.AddressKindFQDN && !tr.caps.InlineFQDN:
			if isWildcard(ref.Entry) && !tr.caps.WildcardFQDN {
				res.untranslatable("wildcard domain " + ref.Entry.FQDN + " has no address object form")
				continue
			}
			name := tr.names.fresh(nsAddress, ref.Entry.FQDN)
			a := firemon.Address{Name: name, Entries: []firemon.AddressEntry{ref.Entry}}
			tr.out.Addresses = append(tr.out.Addresses, a)
			tr.changes.addresses = append(tr.changes.addresses, design.AddAddress{Address: a})
			out = append(out, firemon.NamedAddress(name))
		case ref.IsInline():
			out = append(out, ref)
		default:
			r, ok := tr.addressRef(res, ref.Name)
			if ok && r == nil {
				return nil // a predefined any: the whole side is any
			}
			if ok {
				out = append(out, *r)
			}
		}
	}
	return out
}

// addressRef translates a named address; nil with ok means any.
func (tr *translator) addressRef(res *ruleResult, name string) (*firemon.AddressRef, bool) {
	if reason, bad := tr.broken[nsAddress][name]; bad {
		res.untranslatable(name + ": " + reason)
		return nil, false
	}
	if t, ok := tr.names.lookup(nsAddress, name); ok {
		ref := firemon.NamedAddress(t)
		return &ref, true
	}
	// A predefined source object, such as StoneOS Any.
	set, ok := tr.fw.Address(name)
	switch {
	case !ok:
		res.untranslatable("address " + name + " cannot be resolved")
		return nil, false
	case set.Equal(traffic.AnyAddress()):
		return nil, true
	}
	tr.address(name, "predefined "+name+" on the source", entriesOf(set), false)
	t, _ := tr.names.lookup(nsAddress, name)
	ref := firemon.NamedAddress(t)
	return &ref, true
}

func (tr *translator) ruleServices(res *ruleResult, out *firemon.SecurityRuleSpec, src firemon.SecurityRuleSpec) {
	if len(src.InvalidServices) > 0 {
		res.untranslatable("the rule has unresolved inline services")
	}
	for _, s := range src.Services {
		set, known := tr.fw.Service(s)
		if known && set.IsAny() {
			out.Services, res.apps = nil, nil // a predefined any: the whole field is any
			return
		}
		if app, ok := tr.portlessApplication(set); known && ok {
			// ICMP is an application on port-only targets: a rule of its
			// own matches it, next to the rule for the ports.
			res.apps = append(res.apps, app)
			continue
		}
		name, why, ok := tr.serviceName(s)
		switch {
		case !ok:
			res.untranslatable("service " + s + ": " + why)
		case why != "":
			res.approximate(why)
			out.Services = append(out.Services, name)
		default:
			out.Services = append(out.Services, name)
		}
	}
	if len(src.ServiceEntries) > 0 {
		if tr.caps.InlineServices {
			out.ServiceEntries = src.ServiceEntries
		} else {
			name := "inline-" + src.ID
			tr.service(name, "inline services of rule "+src.ID, src.ServiceEntries, false)
			if t, ok := tr.names.lookup(nsService, name); ok {
				out.Services = append(out.Services, t)
			} else {
				res.untranslatable("inline services of the rule have no target form")
			}
		}
	}
	if src.DefaultPorts {
		if tr.caps.ApplicationDefault {
			out.DefaultPorts = true
		} else {
			res.approximate("application-default dropped: the applications match on any port")
		}
	}
}

func (tr *translator) ruleApplications(res *ruleResult, out *firemon.SecurityRuleSpec, src firemon.SecurityRuleSpec) {
	var missing []string
	for _, a := range src.Applications() {
		t, approx, ok := tr.application(a)
		switch {
		case !ok:
			missing = append(missing, a)
			continue
		case approx:
			res.approximate("application " + a + " written as " + t + " (same protocol, vendor signatures differ)")
		}
		if !slices.Contains(out.Applications(), t) {
			out.Conditions = firemon.AddApplications(out.Conditions, t)
		}
	}
	if len(missing) == 0 {
		return
	}
	if src.Action != firemon.ActionDeny {
		// A permit carried over disabled allows nothing it did not.
		for _, a := range missing {
			res.untranslatable("application " + a + " has no mapping")
		}
		return
	}
	tr.denyWithoutApplications(res, out, src, missing)
}

// denyWithoutApplications keeps a deny rule whose applications the target
// cannot name in force: a deny is never weakened. It drops the
// applications and denies on the rule's services, or, when it has none, on
// the applications' default ports: stricter on those ports, and blind to
// the applications elsewhere, which the report says.
func (tr *translator) denyWithoutApplications(res *ruleResult, out *firemon.SecurityRuleSpec, src firemon.SecurityRuleSpec, missing []string) {
	out.Conditions, out.DefaultPorts = firemon.WithApplications(out.Conditions, nil), false
	what := "applications " + strings.Join(missing, ",") + " have no mapping"
	if len(out.Services) > 0 || len(out.ServiceEntries) > 0 || len(res.apps) > 0 {
		res.approximate(what + "; the deny is kept on its services for every application (stricter)")
		return
	}
	ports, ok := tr.applicationPorts(src.Applications())
	if !ok {
		res.untranslatable(what + " and their ports are unknown; map them (--mapping) or the deny is lost")
		return
	}
	name := "APP_" + strings.Join(src.Applications(), "_")
	if _, done := tr.names.lookup(nsService, name); !done {
		tr.service(name, "default ports of "+strings.Join(src.Applications(), ","), serviceEntries(ports), false)
	}
	t, ok := tr.names.lookup(nsService, name)
	if !ok {
		res.untranslatable(what + "; their ports " + ports.String() + " have no service form")
		return
	}
	out.Services = []string{t}
	res.approximate(what + "; the deny is kept on their default ports " + ports.String() + " for every application (stricter there, blind elsewhere)")
}
