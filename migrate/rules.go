package migrate

import (
	"cmp"
	"context"
	"slices"
	"strconv"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/traffic"
)

// ruleResult is the translation of one source rule.
type ruleResult struct {
	rules    []firemon.SecurityRuleSpec
	fidelity Fidelity
	notes    []string
	// apps are the applications that stand for the rule's services
	// without ports on port-only targets.
	apps []string
}

func (r *ruleResult) approximate(note string) {
	r.notes = append(r.notes, note)
	r.fidelity = max(r.fidelity, FidelityApproximate)
}

func (r *ruleResult) untranslatable(note string) {
	r.notes = append(r.notes, note)
	r.fidelity = FidelityUntranslatable
}

// rules translates the rulebase in order. A rule the target cannot express
// is carried over disabled, with the reason in its description.
func (tr *translator) rules(ctx context.Context) error {
	compiled := tr.fw.Rules() // by position: rule IDs may repeat
	for i, src := range tr.src.Rules {
		if err := ctx.Err(); err != nil {
			return err
		}
		if src.Incomplete != "" {
			tr.item(ItemKindRule, src.ID, FidelityExact, "ignored by the source device ("+src.Incomplete+"); not carried over")
			continue
		}
		res := tr.rule(src, compiled[i])
		var ids []string
		for _, r := range res.rules {
			if res.fidelity == FidelityUntranslatable {
				r.Disabled = true
				r.Description = strings.TrimSpace("[migrate: " + strings.Join(res.notes, "; ") + "] " + r.Description)
			}
			r.ID = tr.ruleID(src, len(ids))
			if !tr.t.Semantics.NumericRuleIDs {
				r.Name = r.ID
			}
			tr.out.Rules = append(tr.out.Rules, r)
			tr.changes.rules = append(tr.changes.rules, design.AddRule{Rule: r})
			ids = append(ids, r.ID)
		}
		if res.fidelity == FidelityUntranslatable && src.Action == firemon.ActionDeny && !src.Disabled {
			tr.disabledDenies = append(tr.disabledDenies, src.ID)
		}
		tr.item(ItemKindRule, src.ID, max(res.fidelity, FidelityExact), strings.Join(res.notes, "; "), ids...)
	}
	return nil
}

// ruleID returns the target identifier of the n-th rule made from src.
func (tr *translator) ruleID(src firemon.SecurityRuleSpec, n int) string {
	if tr.t.Semantics.NumericRuleIDs {
		return strconv.Itoa(len(tr.out.Rules) + 1)
	}
	base := src.Name
	if base == "" {
		base = "rule-" + src.ID
	}
	if n > 0 {
		base += "-" + strconv.Itoa(n+1)
	}
	return tr.names.fresh(nsRule, base)
}

func (tr *translator) rule(src firemon.SecurityRuleSpec, compiled *firemon.SecurityRule) ruleResult {
	res := ruleResult{fidelity: FidelityExact}
	if tr.mergesRuleZones(compiled) {
		res.untranslatable("the zone mapping merges source zone pairs that the rule distinguishes")
	}
	out := firemon.SecurityRuleSpec{
		Name: src.Name, Description: src.Description, From: tr.zones(src.From), To: tr.zones(src.To),
		Action: src.Action, Disabled: src.Disabled, Log: src.Log,
	}
	if tr.t.Semantics.NumericRuleIDs && out.Name == "" {
		out.Name = src.ID
	}
	out.Source = tr.operands(&res, src.Source, src.NegateSource, compiled, "source", src.ID)
	out.Destination = tr.operands(&res, src.Destination, src.NegateDestination, compiled, "destination", src.ID)
	if tr.caps.NegateAddresses {
		out.NegateSource, out.NegateDestination = src.NegateSource, src.NegateDestination
	}
	tr.ruleServices(&res, &out, src)
	tr.ruleApplications(&res, &out, src)
	tr.ruleTime(&res, &out, src)
	for _, u := range firemon.Criteria(src.Conditions) {
		res.untranslatable("criterion not translated: " + u)
	}
	if len(src.Inspection) > 0 {
		res.approximate("inspection not carried over: " + strings.Join(src.Inspection, ", "))
	}
	if src.Group != "" {
		res.notes = append(res.notes, "rule group "+tr.groupName(src.Group)+" not carried over")
	}
	for _, r := range tr.withPortless(&res, out, src) {
		res.rules = append(res.rules, tr.scoped(&res, r, src.Scope)...)
	}
	return res
}

// withPortless returns the rule and, for services without ports on
// port-only targets, a companion rule matching their applications. A rule
// that already matches applications cannot hold both.
func (tr *translator) withPortless(res *ruleResult, out firemon.SecurityRuleSpec, src firemon.SecurityRuleSpec) []firemon.SecurityRuleSpec {
	if len(res.apps) == 0 {
		return []firemon.SecurityRuleSpec{out}
	}
	if len(src.Applications()) > 0 {
		res.untranslatable("services " + strings.Join(res.apps, ",") + " are applications on the target and the rule already matches applications")
		return []firemon.SecurityRuleSpec{out}
	}
	app := out
	app.Services, app.ServiceEntries = nil, nil
	app.Conditions = firemon.WithApplications(app.Conditions, res.apps)
	res.notes = append(res.notes, "services without ports written as applications "+strings.Join(res.apps, ","))
	if len(out.Services) == 0 && len(out.ServiceEntries) == 0 {
		return []firemon.SecurityRuleSpec{app}
	}
	return []firemon.SecurityRuleSpec{out, app}
}

func (tr *translator) groupName(id string) string {
	for _, g := range tr.src.RuleGroups {
		if g.ID == id {
			return g.Name
		}
	}
	return id
}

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

// ruleTime carries the schedule and the validity window; a window the
// target cannot hold inline becomes a schedule.
func (tr *translator) ruleTime(res *ruleResult, out *firemon.SecurityRuleSpec, src firemon.SecurityRuleSpec) {
	if src.Schedule != "" {
		if reason, bad := tr.broken[nsSchedule][src.Schedule]; bad {
			res.untranslatable("schedule " + src.Schedule + ": " + reason)
		} else {
			name, ok := tr.names.lookup(nsSchedule, src.Schedule)
			if !ok {
				// Without its schedule the rule would apply all the time.
				res.untranslatable("schedule " + src.Schedule + " is not defined on the source")
			}
			out.Schedule = name
			if reason := tr.scheduleLoss[src.Schedule]; reason != "" {
				res.approximate(reason)
			}
		}
	}
	if src.Window == (firemon.TimeWindow{}) {
		return
	}
	switch {
	case tr.caps.RuleWindows:
		out.Window = src.Window
	case src.Schedule != "":
		res.untranslatable("a rule with both a schedule and a validity window")
	case src.Window.Start.IsZero():
		res.untranslatable("a validity window without a start")
	default:
		s, reason, f := tr.schedule(firemon.Schedule{Windows: []firemon.TimeWindow{src.Window}})
		if f == FidelityUntranslatable {
			res.untranslatable(reason)
			return
		}
		s.Name = tr.names.fresh(nsSchedule, "window-"+src.ID)
		s.Description = "validity of rule " + src.ID
		tr.out.Schedules = append(tr.out.Schedules, s)
		tr.changes.schedules = append(tr.changes.schedules, design.AddSchedule{Schedule: s})
		out.Schedule = s.Name
		if f == FidelityApproximate {
			res.approximate(reason)
		}
	}
}

// scoped writes a rule-type the target lacks as explicit zone pairs.
func (tr *translator) scoped(res *ruleResult, r firemon.SecurityRuleSpec, scope firemon.ZoneScope) []firemon.SecurityRuleSpec {
	if scope == firemon.ZoneScopeAny || tr.caps.RuleTypes {
		r.Scope = scope
		return []firemon.SecurityRuleSpec{r}
	}
	from, to := r.From, r.To
	all := tr.allZones()
	if len(from) == 0 {
		from = all
	}
	if len(to) == 0 {
		to = all
	}
	var out []firemon.SecurityRuleSpec
	for _, f := range from {
		for _, t := range to {
			if (scope == firemon.ZoneScopeIntra) != (f == t) {
				continue
			}
			p := r
			p.From, p.To = []string{f}, []string{t}
			out = append(out, p)
		}
	}
	res.notes = append(res.notes, "rule-type "+scope.String()+" written as "+strconv.Itoa(len(out))+" zone pairs")
	return out
}

func (tr *translator) allZones() []string {
	out := make([]string, 0, len(tr.out.Zones))
	for _, z := range tr.out.Zones {
		out = append(out, z.Name)
	}
	return out
}

// defaults makes the source's default actions explicit where the target's
// differ, as last rules.
func (tr *translator) defaults() {
	src, dst := tr.src.Semantics, tr.t.Semantics
	add := func(scope firemon.ZoneScope, action firemon.Action, what string) {
		res := ruleResult{fidelity: FidelityExact}
		base := firemon.SecurityRuleSpec{Name: "migrated " + what + " default", Action: action, Description: "the source device's " + what + " default action"}
		rules := tr.scoped(&res, base, scope)
		if len(rules) == 0 {
			tr.item(ItemKindDefault, what, FidelityApproximate, "the zone pairs needed to express the source default action are missing")
			return
		}
		var ids []string
		for _, r := range rules {
			r.ID = tr.ruleID(firemon.SecurityRuleSpec{ID: what + "-default", Name: "migrated-" + what + "-default"}, len(ids))
			if !tr.t.Semantics.NumericRuleIDs {
				r.Name = r.ID
			}
			tr.out.Rules = append(tr.out.Rules, r)
			tr.changes.rules = append(tr.changes.rules, design.AddRule{Rule: r})
			ids = append(ids, r.ID)
		}
		tr.item(ItemKindDefault, what, FidelityExact, "the target's default differs: "+action.String()+" made explicit", ids...)
	}
	if defaultAction(src.IntrazoneAction) != defaultAction(dst.IntrazoneAction) {
		add(firemon.ZoneScopeIntra, defaultAction(src.IntrazoneAction), "intrazone")
	}
	if defaultAction(src.InterzoneAction) != defaultAction(dst.InterzoneAction) {
		add(firemon.ZoneScopeInter, defaultAction(src.InterzoneAction), "interzone")
	}
}

func defaultAction(action firemon.Action) firemon.Action { return cmp.Or(action, firemon.ActionDeny) }
