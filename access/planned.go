package access

import (
	"slices"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/traffic"
)

// PlannedRule is a security rule a verified plan adds or modifies, in full,
// as it will be on the device: what an operator reviews before the change.
type PlannedRule struct {
	// Kind is "add" or "modify".
	Kind string `json:"kind"`
	// Before is the rule a new rule goes before; empty means the end.
	Before string `json:"before,omitempty"`
	// Anchor is the original definition of the insertion point in the device snapshot.
	Anchor *RuleDetail `json:"anchor,omitempty"`
	// Rule is the rule after the change; Original the rule before a
	// modification, and Fields the dimensions modified.
	Rule     RuleDetail  `json:"rule"`
	Original *RuleDetail `json:"original,omitempty"`
	Fields   []string    `json:"fields,omitempty"`
	// AddedMembers are the actual new references in each changed dimension.
	AddedMembers map[string][]Object `json:"added_members,omitempty"`
	// Created names the objects the plan creates.
	Created []string `json:"created,omitempty"`
	// opens is the traffic the change starts to match: the new rule's
	// match, or what an extension adds; it maps changes to flows.
	opens []traffic.Space
}

// OpensTraffic reports whether this change adds a match for any part of the observed traffic.
func (pr *PlannedRule) OpensTraffic(region traffic.Region) bool {
	return slices.ContainsFunc(pr.opens, region.Overlaps)
}

// PlannedRules applies the plan to a copy of fw and describes every rule
// it adds or modifies. A plan that does not apply describes nothing.
func PlannedRules(fw *firemon.Firewall, plan *design.Plan) []PlannedRule {
	if fw == nil || plan == nil || len(plan.Changes) == 0 {
		return nil
	}
	after, err := plan.ApplyTo(fw)
	if err != nil {
		return nil
	}
	return plannedRules(fw, after, plan)
}

func plannedRules(fw, after *firemon.Firewall, plan *design.Plan) []PlannedRule {
	created := createdNames(plan.Changes)
	var out []PlannedRule
	for _, c := range plan.Changes {
		switch x := c.(type) {
		case design.AddRule:
			if pr, ok := addedRule(fw, after, x, created); ok {
				out = append(out, pr)
			}
		case design.ExtendRule:
			if i := slices.IndexFunc(out, func(p PlannedRule) bool { return p.Kind == "modify" && p.Rule.RuleID == x.RuleID }); i >= 0 {
				out[i].recordExtension(x.Field.String())
				continue
			}
			if pr, ok := extendedRule(fw, after, x, created); ok {
				out = append(out, pr)
			}
		}
	}
	return out
}

// preview binds the rule details and risk findings to one simulated configuration.
func previewPlan(f *ClusterAssessment, fw *firemon.Firewall) {
	if f.Plan == nil || !f.Plan.Verified || len(f.Plan.Changes) == 0 {
		return
	}
	after, risks, err := f.Plan.Preview(fw)
	if err != nil {
		return
	}
	f.Risks = risks
	f.Planned = plannedRules(fw, after, f.Plan)
}

// createdNames are the objects a plan creates.
func createdNames(changes []design.Change) []string {
	var out []string
	for _, c := range changes {
		switch x := c.(type) {
		case design.AddSchedule:
			out = append(out, x.Schedule.Name)
		case design.AddAddress:
			out = append(out, x.Address.Name)
		case design.AddService:
			out = append(out, x.Service.Name)
		case design.AddAddressGroup:
			out = append(out, x.Group.Name)
		case design.AddServiceGroup:
			out = append(out, x.Group.Name)
		}
	}
	return out
}

// usedCreated keeps only objects referenced by this rule, including members of groups.
func usedCreated(rule RuleDetail, created []string) []string {
	if len(created) == 0 {
		return nil
	}
	used := make(map[string]bool)
	var visit func(Object)
	visit = func(o Object) {
		used[o.Name] = true
		for _, m := range o.Members {
			visit(m)
		}
	}
	for _, refs := range [][]Object{rule.Source, rule.Destination, rule.Services} {
		for _, o := range refs {
			visit(o)
		}
	}
	if rule.Schedule != nil {
		visit(*rule.Schedule)
	}
	return slices.DeleteFunc(slices.Clone(created), func(name string) bool { return !used[name] })
}

// addedRule describes a rule the plan adds, as the firewall will hold it.
func addedRule(fw, after *firemon.Firewall, x design.AddRule, created []string) (PlannedRule, bool) {
	d := details(after, []string{x.Rule.ID}, nil)
	if len(d) != 1 {
		return PlannedRule{}, false
	}
	pr := PlannedRule{Kind: "add", Before: x.Before, Rule: d[0], Created: usedCreated(d[0], created)}
	if x.Before != "" {
		if anchor := RuleDefinitions(fw, []string{x.Before}); len(anchor) == 1 {
			pr.Anchor = &anchor[0]
		}
	}
	if r, ok := after.Rule(x.Rule.ID); ok {
		pr.opens = []traffic.Space{plannedMatch(after, r)}
	}
	return pr, true
}

// A rule with application-default has a broad static match. Use the
// application's actual service only when the device can resolve it fully.
func plannedMatch(fw *firemon.Firewall, r *firemon.SecurityRule) traffic.Space {
	m := r.Match()
	if r.DefaultPorts() {
		if services, exact := fw.RuleServices(r, r.Applications()); exact {
			m.Service = services
		}
	}
	return m
}

// extendedRule describes a rule the plan extends, before and after.
func extendedRule(fw, after *firemon.Firewall, x design.ExtendRule, created []string) (PlannedRule, bool) {
	was, now := details(fw, []string{x.RuleID}, nil), details(after, []string{x.RuleID}, nil)
	if len(was) != 1 || len(now) != 1 {
		return PlannedRule{}, false
	}
	pr := PlannedRule{Kind: "modify", Rule: now[0], Original: &was[0], Created: usedCreated(now[0], created)}
	pr.recordExtension(x.Field.String())
	a, ok1 := after.Rule(x.RuleID)
	b, ok2 := fw.Rule(x.RuleID)
	if ok1 && ok2 {
		pr.opens = plannedMatch(after, a).Subtract(plannedMatch(fw, b))
	}
	return pr, true
}

// Members returns the configured references for an extendable rule dimension.
func (r RuleDetail) Members(field string) []Object {
	switch field {
	case "source":
		return r.Source
	case "destination":
		return r.Destination
	case "service":
		return r.Services
	default:
		return nil
	}
}

func (pr *PlannedRule) recordExtension(field string) {
	if slices.Contains(pr.Fields, field) {
		return
	}
	pr.Fields = append(pr.Fields, field)
	before := pr.Original.Members(field)
	for _, member := range pr.Rule.Members(field) {
		if slices.ContainsFunc(before, func(old Object) bool {
			return old.Name == member.Name && (old.Name != "" || slices.Equal(old.Values, member.Values))
		}) {
			continue
		}
		if pr.AddedMembers == nil {
			pr.AddedMembers = make(map[string][]Object)
		}
		pr.AddedMembers[field] = append(pr.AddedMembers[field], member)
	}
}

func (pr *PlannedRule) opensSlice(s policySlice) bool {
	if !pr.matchesZones(s.from, s.to) || !pr.OpensTraffic(s.space) {
		return false
	}
	return len(pr.Rule.Applications) == 0 || slices.ContainsFunc(pr.Rule.Applications, func(app string) bool {
		return slices.ContainsFunc(s.applications, func(name string) bool { return strings.EqualFold(name, app) })
	})
}
