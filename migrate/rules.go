package migrate

import (
	"cmp"
	"context"
	"strconv"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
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
		if src.Unrestorable {
			res.approximate("native rule attributes cannot be reproduced on the target")
		}
		if len(src.Tags) > 0 {
			res.approximate(nativeTagsLost)
		}
		if tr.src.TimeZoneFallback && compiled[i].Scheduled() {
			res.approximate("device time zone is unconfirmed")
		}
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
	if src.Action != firemon.ActionPermit && src.Action != firemon.ActionDeny {
		res.untranslatable("unknown source action, no target rule emitted")
		return res
	}
	if src.DenyResponse != "" {
		res.approximate("the native deny response cannot be reproduced on the target")
	}
	if len(src.Handling) != 0 {
		// An active permit without its controls can admit more traffic.
		// Keep a deny effective even when its controls need review.
		const reason = "native traffic controls cannot be translated"
		if src.Action == firemon.ActionPermit {
			res.untranslatable(reason)
		} else {
			res.approximate(reason)
		}
	}
	if tr.mergesRuleZones(compiled) {
		res.untranslatable("the zone mapping merges source zone pairs that the rule distinguishes")
	}
	out := firemon.SecurityRuleSpec{
		Name: src.Name, Description: src.Description, From: tr.zones(src.From), To: tr.zones(src.To),
		Action: src.Action, Disabled: src.Disabled, Log: src.Log,
	}
	if out.Log.Deny && !tr.caps.LogDeny {
		out.Log.Deny = false
		if out.Action == firemon.ActionDeny {
			out.Log.End = true
		}
		res.approximate("native packet-deny logging cannot be reproduced; denials use session-end logging")
	}
	if out.Log.Forward != "" && !tr.caps.LogForwarding {
		out.Log.Forward = ""
		res.approximate("configure a target logging destination separately")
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
	add := func(scope firemon.ZoneScope, source, target firemon.Action, nativeResponse bool) {
		what, action := scope.String(), defaultAction(source)
		const responseLoss = "the native default deny response cannot be verified on the target"
		if action == defaultAction(target) {
			if nativeResponse {
				tr.item(ItemKindDefault, what, FidelityApproximate, responseLoss)
			}
			return
		}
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
		reason := "the target's default differs: " + action.String() + " made explicit"
		if nativeResponse && action == firemon.ActionDeny {
			res.approximate(responseLoss)
			reason += "; " + responseLoss
		}
		tr.item(ItemKindDefault, what, res.fidelity, reason, ids...)
	}
	add(firemon.ZoneScopeIntra, src.IntrazoneAction, dst.IntrazoneAction,
		src.IntrazoneDenyResponse != "" || dst.IntrazoneDenyResponse != "")
	add(firemon.ZoneScopeInter, src.InterzoneAction, dst.InterzoneAction,
		src.InterzoneDenyResponse != "" || dst.InterzoneDenyResponse != "")
}

func defaultAction(action firemon.Action) firemon.Action { return cmp.Or(action, firemon.ActionDeny) }
