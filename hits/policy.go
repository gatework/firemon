package hits

import (
	"reflect"
	"slices"

	"github.com/gatework/firemon"
)

// CountersFor selects observations attributable to the same policy on the
// collecting member and the firewall under review. It returns a new slice.
// An HA peer can reuse a rule ID for a different match or intercept that
// rule's traffic at an earlier position.
func (s Snapshot) CountersFor(member, reviewed *firemon.Firewall) []Counter {
	if len(s.Counters) == 0 || member == nil || reviewed == nil || member.Vendor() != reviewed.Vendor() || member.VirtualSystem() != reviewed.VirtualSystem() || !s.MatchesVirtualSystem(member.VirtualSystem()) || !s.MatchesConfig(member.Vendor(), member.Fingerprint()) {
		return nil
	}
	before := member.Rules()
	source := uniqueRules(before)
	target := source
	after := before
	var changed []int
	if member.Fingerprint() != reviewed.Fingerprint() {
		after = reviewed.Rules()
		target = uniqueRules(after)
		changed = changedRulePositions(member, reviewed, before, after)
	}
	return slices.DeleteFunc(slices.Clone(s.Counters), func(c Counter) bool {
		a, b := source[c.Rule], target[c.Rule]
		if a == nil || b == nil || a.RuleNumber() != b.RuleNumber() {
			return true
		}
		for _, pos := range changed {
			if pos+1 > a.RuleNumber() {
				break
			}
			if pos+1 == a.RuleNumber() || couldIntercept(before[pos], a) || couldIntercept(after[pos], b) {
				return true
			}
		}
		return false
	})
}

// changedRulePositions compares the aligned prefixes once for all counters.
func changedRulePositions(member, reviewed *firemon.Firewall, before, after []*firemon.SecurityRule) []int {
	var checked, sharedInputs bool
	var changed []int
	for i := range min(len(before), len(after)) {
		a, b := before[i], after[i]
		if !reflect.DeepEqual(a.Spec(), b.Spec()) || !a.Match().Equal(b.Match()) || !a.Bound().Equal(b.Bound()) || a.Decidable() != b.Decidable() {
			changed = append(changed, i)
			continue
		}
		// Exact, unscheduled matches carry their resolved address and
		// service sets. Conditional matches and schedules also depend on
		// the member's policy objects, application book and clock.
		if a.Decidable() && b.Decidable() && !a.Scheduled() && !b.Scheduled() {
			continue
		}
		if !checked {
			sharedInputs = reflect.DeepEqual(policyInputs(member), policyInputs(reviewed))
			checked = true
		}
		if !sharedInputs {
			changed = append(changed, i)
		}
	}
	return changed
}

func couldIntercept(earlier, rule *firemon.SecurityRule) bool {
	if earlier.Ignored() || !earlier.Bound().Overlaps(rule.Bound()) {
		return false
	}
	if earlier.Scope() != firemon.ZoneScopeAny && rule.Scope() != firemon.ZoneScopeAny && earlier.Scope() != rule.Scope() {
		return false
	}
	from, to := earlier.Zones()
	targetFrom, targetTo := rule.Zones()
	meet := func(a, b []string) bool {
		return len(a) == 0 || len(b) == 0 || slices.ContainsFunc(a, func(z string) bool { return slices.Contains(b, z) })
	}
	return meet(from, targetFrom) && meet(to, targetTo)
}

func uniqueRules(policy []*firemon.SecurityRule) map[string]*firemon.SecurityRule {
	rules := make(map[string]*firemon.SecurityRule, len(policy))
	for _, r := range policy {
		if _, seen := rules[r.ID()]; seen {
			rules[r.ID()] = nil
		} else {
			rules[r.ID()] = r
		}
	}
	return rules
}

// policyInputs retains the member-specific definitions that can affect a
// security rule beyond its declarative specification.
func policyInputs(fw *firemon.Firewall) firemon.Config {
	c := fw.Config()
	return firemon.Config{
		Vendor: c.Vendor, Semantics: c.Semantics, TimeZone: fw.Location().String(), TimeZoneFallback: c.TimeZoneFallback,
		Addresses: c.Addresses, AddressGroups: c.AddressGroups, Services: c.Services, ServiceGroups: c.ServiceGroups,
		Schedules: c.Schedules, RuleGroups: c.RuleGroups, Applications: c.Applications, ApplicationGroups: c.ApplicationGroups,
	}
}
