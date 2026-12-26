package design

import (
	"slices"
	"strconv"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// extendable reports whether growing r cannot affect other zone pairs and
// r's match is exact and unconditional.
func extendable(r *firemon.SecurityRule, from, to string, intent Intent) bool {
	if len(intent.Applications) != 0 || r.Action() != firemon.ActionPermit || !r.Decidable() || r.Ignored() {
		return false
	}
	s := r.Spec()
	return !s.HasUnrenderedAttributes() && sameTime(s, intent) &&
		slices.Equal(s.From, []string{from}) && slices.Equal(s.To, []string{to}) &&
		!s.NegateSource && !s.NegateDestination && len(s.ServiceEntries) == 0 && len(s.Applications()) == 0
}

// sameTime reports whether r is in force exactly when the intent asks:
// growing a rule extends the new traffic to the rule's own schedule, so a
// permanent intent grows only permanent rules and a scheduled one only rules
// on the same schedule.
func sameTime(s firemon.SecurityRuleSpec, intent Intent) bool {
	if s.Window != (firemon.TimeWindow{}) || !intent.Until.IsZero() {
		return false
	}
	return s.Schedule == intent.Schedule
}

func (p *Planner) newRule(n accessGap, s traffic.Space, intent Intent, cat *catalog) AddRule {
	index := cat.nextRule()
	name := p.naming.Rule(intent, index)
	if intent.Name == "" {
		name = cat.dated("P", p.now()) // P-20261118-001: the day and its sequence
	}
	r := firemon.SecurityRuleSpec{
		Name: cat.unique(name), Description: intent.Description,
		From: []string{n.from}, To: []string{n.to}, Action: firemon.ActionPermit, Schedule: intent.Schedule,
		Conditions: firemon.WithApplications(nil, intent.Applications),
	}
	if !intent.Until.IsZero() && p.caps.RuleWindows && intent.Schedule == "" {
		r.Window = firemon.TimeWindow{End: intent.Until}
	}
	s.Src, s.Dst = cat.anyFor(s.Src, s.Dst), cat.anyFor(s.Dst, s.Src)
	// Best practice: a rule says why it exists and logs its sessions.
	if r.Description == "" {
		r.Description = r.Name + "-By-Firemon"
	}
	if !intent.NoLog {
		r.Log = firemon.Logging{Start: true, End: true, Forward: p.logForwarding(intent)}
	}
	p.setRuleOperands(&r, s, intent, cat)
	r.ID = p.ruleID(r.Name, index)
	add := AddRule{Rule: r}
	if n.firstDenyRule != nil {
		add.Before = n.firstDenyRule.ID()
	}
	return add
}

func (p *Planner) applicationDefault(in Intent, service traffic.ServiceSet) bool {
	if !p.fw.Semantics().PortServicesOnly || len(in.Applications) != 1 || service.IsAny() || portProtocols.ContainsSet(service) {
		return false
	}
	ports, ok := p.fw.ApplicationPorts(in.Applications[0])
	_, group := p.fw.ApplicationGroupMembers(in.Applications[0])
	return ok && !group && ports.Equal(service) && (in.Service.IsAny() || in.Service.IsEmpty() || in.Service.Equal(ports))
}

func (p *Planner) setRuleOperands(r *firemon.SecurityRuleSpec, s traffic.Space, in Intent, cat *catalog) {
	for _, name := range cat.groupAddresses(cat.addressNames(s.Src), s.Src, p.naming.Group(r.Name, FieldSource)) {
		r.Source = append(r.Source, firemon.NamedAddress(name))
	}
	for _, name := range cat.groupAddresses(cat.addressNames(s.Dst), s.Dst, p.naming.Group(r.Name, FieldDestination)) {
		r.Destination = append(r.Destination, firemon.NamedAddress(name))
	}
	if p.applicationDefault(in, s.Service) {
		r.DefaultPorts = true
		return
	}
	r.Services = cat.groupServices(cat.serviceNames(s.Service), s.Service, p.naming.Group(r.Name, FieldService))
}

// ruleID assigns a numeric ID above every existing rule and rule group on
// vendors with device-numbered rules, and the rule name elsewhere.
func (p *Planner) ruleID(name string, index int) string {
	if !p.fw.Semantics().NumericRuleIDs {
		return name
	}
	highest := 0
	for _, r := range p.fw.Rules() {
		if n, err := strconv.Atoi(r.ID()); err == nil && n > highest {
			highest = n
		}
	}
	for _, g := range p.fw.RuleGroups() {
		if n, err := strconv.Atoi(g.ID); err == nil && n > highest {
			highest = n
		}
	}
	return strconv.Itoa(highest + 1 + index)
}
