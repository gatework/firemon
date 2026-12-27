package migrate

import (
	"cmp"
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// readback compares the actual commands against the intended target and the
// translated rules against their sources, preserving first-match order.
func (tr *translator) readback(ctx context.Context, res *Result, expected *firemon.Firewall) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if tr.t.Render == nil {
		unverified(res, "target renderer unavailable")
		return nil
	}
	script, err := tr.t.Render(res.Plan)
	if err != nil {
		return fmt.Errorf("migrate: render target: %w", err)
	}
	res.Script = script
	tr.verifyCommands(ctx, res, expected)
	return nil
}

func (tr *translator) verifyCommands(ctx context.Context, res *Result, expected *firemon.Firewall) {
	parse := tr.t.Parse
	if tr.t.ParseContext != nil {
		parse = func(text string) (*firemon.Config, error) { return tr.t.ParseContext(ctx, text) }
	}
	if parse == nil {
		unverified(res, "target parser unavailable")
		return
	}
	back, err := parse(strings.Join(res.Script.Commands, "\n") + "\n")
	if err != nil {
		unverified(res, "target commands could not be parsed: "+err.Error())
		return
	}
	if back == nil || back.Vendor != tr.t.Vendor {
		unverified(res, "readback did not identify the target vendor")
		return
	}
	out, err := firemon.Compile(back)
	if err != nil {
		unverified(res, "target commands could not be compiled: "+err.Error())
		return
	}
	res.ReadbackFingerprint = out.Fingerprint()
	if expected.VirtualSystem() != out.VirtualSystem() {
		unverified(res, "target commands selected a different virtual system")
		return
	}
	// Migrations generate local definitions. An inherited or shadowed
	// declaration is outside that scope even when its current set is equal.
	if d := back.Declarations; d != nil && (len(d.Shared) != 0 || len(d.Unrestorable) != 0) {
		unverified(res, "target commands introduced shared or unrestorable definitions")
		return
	}
	diagnostics := 0
	for _, d := range back.Diagnostics {
		if d.Impact != firemon.DiagnosticInformational {
			diagnostics++
		}
	}
	if diagnostics > 0 {
		unverified(res, fmt.Sprintf("target parser could not account for %d command diagnostics", diagnostics))
	}
	tr.checkItems(ctx, res, expected, out, back)
	tr.verifyPolicyRoutes(res.Items, out)
}

func (tr *translator) checkItems(ctx context.Context, res *Result, expected, out *firemon.Firewall, back *firemon.Config) {
	want := targetRecords(tr.out, expected)
	got := targetRecords(back, out)
	records, diff := want.differences(got)
	tr.review = append(tr.review, records...)
	if res.ReadbackIssue == "" {
		res.ReadbackIssue = diff
	}
	src := tr.fw.Rules()
	rule := 0
	sameDefaults := defaultAction(tr.out.Semantics.IntrazoneAction) == defaultAction(back.Semantics.IntrazoneAction) &&
		defaultAction(tr.out.Semantics.InterzoneAction) == defaultAction(back.Semantics.InterzoneAction) &&
		tr.out.Semantics.IntrazoneDenyResponse == back.Semantics.IntrazoneDenyResponse &&
		tr.out.Semantics.InterzoneDenyResponse == back.Semantics.InterzoneDenyResponse
	ordered := slices.EqualFunc(expected.Rules(), out.Rules(), func(a, b *firemon.SecurityRule) bool { return a.ID() == b.ID() })
	natOrder := slices.EqualFunc(expected.NATRules(), out.NATRules(), func(a, b *firemon.NATRule) bool {
		return a.Spec().ID == b.Spec().ID && a.Translates(firemon.NATKindDestination) == b.Translates(firemon.NATKindDestination)
	}) && slices.EqualFunc(expected.StaticMappings(), out.StaticMappings(), func(a, b *firemon.StaticMapping) bool { return a.Spec().ID == b.Spec().ID })
	mappings := sourceMappings(tr.fw)
	changes := tr.destinationChanges()
	shifted := tr.shiftedSchedules(out)
	changedRoutes := tr.changedRouteExits(ctx, out)
	different := !sameDefaults || !ordered || !natOrder
	for i := range res.Items {
		it := &res.Items[i]
		schedule := it.Source
		if it.Kind == ItemKindRule {
			schedule = src[rule].Spec().Schedule
			tr.checkRule(it, src[rule], out, changes)
			rule++
		} else if it.Fidelity == FidelityExact {
			it.review(tr.objectDifference(it, out))
		}
		if (it.Kind == ItemKindSchedule || it.Kind == ItemKindRule) && shifted[schedule] && it.Fidelity != FidelityUntranslatable && len(it.Target) > 0 {
			it.review("the target interprets the recurring schedule in a different time zone")
			different = true
		}
		switch {
		case it.Kind == ItemKindRoute && it.Fidelity == FidelityExact && changedRoutes[it.Source]:
			it.review("static forwarding could not be verified against the source routing table")
			different = true
		case (it.Kind == ItemKindRule || it.Kind == ItemKindDefault) && !ordered:
			it.review("target rule order differs after command readback")
		case it.Kind == ItemKindDefault && !sameDefaults:
			it.review("the source default action could not be established on the target")
		case it.Kind == ItemKindNAT && !natOrder:
			it.review("target NAT order differs after command readback")
		case it.Kind == ItemKindNAT && mappings[it.Source] != nil && it.Fidelity == FidelityExact && !mappingReadBack(mappings[it.Source], out, it.Target):
			it.review("bidirectional address translation differs after command readback")
			different = true
		}
		for _, name := range it.Target {
			key := recordKey{kind: it.Kind, name: name}
			if !want.same(got, key) {
				it.review("target command readback differs for " + name)
				different = true
				break
			}
		}
	}
	if different && res.ReadbackIssue == "" {
		res.ReadbackIssue = "target command readback differs from the planned configuration"
	}
}

// changedRouteExits compares the source and realized routing decisions across each
// entire static prefix, including more-specific routes, recursive gateways and ECMP.
func (tr *translator) changedRouteExits(ctx context.Context, back *firemon.Firewall) map[string]bool {
	checked := make(map[string]bool, len(tr.src.Routes))
	for _, r := range tr.src.Routes {
		if ctx.Err() != nil {
			break
		}
		key := r.VirtualRouter + " " + r.Destination.String()
		if _, seen := checked[key]; seen {
			continue
		}
		vr := cmp.Or(r.VirtualRouter, tr.src.Semantics.DefaultVirtualRouter)
		addresses := traffic.NewAddressSet(r.Destination)
		before, lostBefore := tr.fw.Forward(vr, addresses)
		after, lostAfter := back.Forward(tr.vr(vr), addresses)
		checked[key] = !lostBefore.Equal(lostAfter) || len(before) != len(after) ||
			(len(before) > 0 && !tr.sameForwardingExits(before, after, true))
	}
	return checked
}

// Absolute windows carry their own instants. Recurrences follow the device
// clock, even when both parsers read identical fields from the commands.
func (tr *translator) shiftedSchedules(target *firemon.Firewall) map[string]bool {
	if reflect.DeepEqual(tr.fw.Location(), target.Location()) {
		return nil
	}
	shifted := make(map[string]bool)
	for _, s := range tr.src.Schedules {
		shifted[s.Name] = len(s.Recurrences) != 0
	}
	return shifted
}

func (tr *translator) checkRule(it *Item, r *firemon.SecurityRule, out *firemon.Firewall, changes []destinationChange) {
	if len(it.Target) == 0 {
		if !r.Ignored() {
			it.review("the source rule has no target rule")
		}
		return
	}
	if it.Fidelity != FidelityUntranslatable {
		it.review(tr.compare(r, out, it.Target))
		if !r.Ignored() && slices.ContainsFunc(changes, func(d destinationChange) bool { return d.affects(r.Bound()) }) {
			it.review("the original and translated destinations or ports match at different policy stages")
		}
	}
}

// objectDifference compares source and realized object contents even if
// the translation changed the definition from an object to a group.
func (tr *translator) objectDifference(it *Item, out *firemon.Firewall) string {
	if len(it.Target) != 1 {
		return ""
	}
	name := it.Target[0]
	switch it.Kind {
	case ItemKindAddress, ItemKindAddressGroup:
		a, src := tr.fw.Address(it.Source)
		b, dst := out.Address(name)
		if !src || !dst || !a.Equal(b) {
			return "the address set could not be verified against the source"
		}
	case ItemKindService, ItemKindServiceGroup:
		a, src := tr.fw.Service(it.Source)
		b, dst := out.Service(name)
		if !src || !dst || !a.Equal(b) {
			return "the service set could not be verified against the source"
		}
	case ItemKindUnset, ItemKindVirtualRouter, ItemKindZone, ItemKindInterface, ItemKindRoute, ItemKindSchedule,
		ItemKindRule, ItemKindNAT, ItemKindDefault, ItemKindPolicyRoute, ItemKindPolicyBinding, ItemKindExternal:
	}
	return ""
}

// sourceMappings links both representations of a bidirectional rule to its
// report entry, including a reverse mapping paired with a dynamic rule.
func sourceMappings(fw *firemon.Firewall) map[string]*firemon.StaticMapping {
	out := make(map[string]*firemon.StaticMapping)
	for _, m := range fw.StaticMappings() {
		id := "static " + m.Spec().ID
		if m.Spec().InboundOnly {
			id = m.Spec().ID
		}
		out[id] = m
	}
	return out
}

func mappingReadBack(src *firemon.StaticMapping, fw *firemon.Firewall, ids []string) bool {
	for _, m := range fw.StaticMappings() {
		if !slices.Contains(ids, m.Spec().ID) || !src.Decidable() || !m.Decidable() || src.Enabled() != m.Enabled() ||
			!src.Real().Equal(m.Real()) || !src.Mapped().Equal(m.Mapped()) {
			continue
		}
		if !m.Spec().InboundOnly {
			return true
		}
		for _, n := range fw.NATRules() {
			if n.Spec().ID == m.Spec().ID && n.Decidable() && n.Spec().Disabled == m.Spec().Disabled &&
				n.Match().Src.Equal(src.Real()) && n.Translated(firemon.NATKindSource).Equal(src.Mapped()) {
				return true
			}
		}
	}
	return false
}

func unverified(res *Result, reason string) {
	res.ReadbackIssue = reason
	for i := range res.Items {
		res.Items[i].review(reason)
	}
}

func (it *Item) review(reason string) {
	if reason == "" || it.Fidelity == FidelityUntranslatable {
		return
	}
	it.Fidelity = FidelityApproximate
	if it.Reason != "" {
		it.Reason += "; "
	}
	it.Reason += reason
}

func (tr *translator) compare(src *firemon.SecurityRule, out *firemon.Firewall, ids []string) string {
	if !src.Decidable() {
		return "the source rule cannot be evaluated exactly, so the translation cannot be verified"
	}
	rules := make([]*firemon.SecurityRule, 0, len(ids))
	for _, id := range ids {
		r, ok := out.Rule(id)
		if !ok {
			return "translated rule " + id + " is missing"
		}
		if r.Action() != src.Action() {
			return "action differs"
		}
		if r.Spec().Disabled != src.Spec().Disabled {
			return "enabled state differs"
		}
		if r.Spec().Log != src.Spec().Log {
			return "logging differs"
		}
		if !r.Decidable() {
			return "the translated rule cannot be evaluated exactly"
		}
		rules = append(rules, r)
	}
	if src.Scope() != firemon.ZoneScopeAny && !tr.caps.RuleTypes {
		if !tr.sameScopedMatch(src, rules) {
			return "match differs on a translated zone pair"
		}
		return ""
	}
	from, to := src.Zones()
	from, to = tr.zones(from), tr.zones(to)
	var union traffic.Region
	for _, r := range rules {
		rf, rt := r.Zones()
		if r.Scope() != src.Scope() || !slices.Equal(from, rf) || !slices.Equal(to, rt) {
			return "zones differ"
		}
		union = union.Add(r.Match())
	}
	if !sameMatch(src.Match(), union) {
		return "match differs after translation"
	}
	return ""
}

// Every expanded zone pair must contain the full source match. Comparing
// the union across pairs would hide a missing match on one of them.
func (tr *translator) sameScopedMatch(src *firemon.SecurityRule, rules []*firemon.SecurityRule) bool {
	type pair struct{ from, to string }
	zones := make([]string, 0, len(tr.src.Zones))
	for _, z := range tr.src.Zones {
		zones = append(zones, z.Name)
	}
	from, to := src.Zones()
	if len(from) == 0 {
		from = zones
	}
	if len(to) == 0 {
		to = zones
	}
	pairs := make(map[pair]traffic.Region)
	for _, f := range from {
		for _, t := range to {
			if src.Applies(f, t) {
				pairs[pair{tr.zone(f), tr.zone(t)}] = traffic.Region{}
			}
		}
	}
	for _, r := range rules {
		rf, rt := r.Zones()
		if r.Scope() != firemon.ZoneScopeAny || len(rf) != 1 || len(rt) != 1 {
			return false
		}
		key := pair{rf[0], rt[0]}
		prior, ok := pairs[key]
		if !ok {
			return false
		}
		pairs[key] = prior.Add(r.Match())
	}
	for _, actual := range pairs {
		if !sameMatch(src.Match(), actual) {
			return false
		}
	}
	return true
}

func sameMatch(space traffic.Space, region traffic.Region) bool {
	want := traffic.NewRegion(space)
	return want.SubtractRegion(region).IsEmpty() && region.SubtractRegion(want).IsEmpty()
}
