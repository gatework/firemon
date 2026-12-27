package firemon

import "slices"

// Clone returns an independent copy of the Route definition.
func (r Route) Clone() Route {
	r.Objects = slices.Clone(r.Objects)
	return r
}

// Clone returns an independent copy of the Address definition.
func (a Address) Clone() Address {
	a.Tags = slices.Clone(a.Tags)
	a.Entries, a.Invalid = slices.Clone(a.Entries), slices.Clone(a.Invalid)
	return a
}

// Clone returns an independent copy of the AddressGroup definition.
func (g AddressGroup) Clone() AddressGroup {
	g.Tags = slices.Clone(g.Tags)
	g.Members, g.Entries, g.Invalid = slices.Clone(g.Members), slices.Clone(g.Entries), slices.Clone(g.Invalid)
	return g
}

// Clone returns an independent copy of the Service definition.
func (s Service) Clone() Service {
	s.Tags = slices.Clone(s.Tags)
	s.Entries, s.Invalid = slices.Clone(s.Entries), slices.Clone(s.Invalid)
	return s
}

// Clone returns an independent copy of the ServiceGroup definition.
func (g ServiceGroup) Clone() ServiceGroup {
	g.Tags = slices.Clone(g.Tags)
	g.Members = slices.Clone(g.Members)
	return g
}

// Clone returns an independent copy of the Schedule definition.
func (s Schedule) Clone() Schedule {
	s.Tags = slices.Clone(s.Tags)
	s.Windows = slices.Clone(s.Windows)
	s.Recurrences = cloneEach(s.Recurrences, func(r Recurrence) Recurrence {
		r.Days = slices.Clone(r.Days)
		r.MonthDays = slices.Clone(r.MonthDays)
		return r
	})
	return s
}

// Clone returns an independent copy of the StaticMappingSpec definition.
func (m StaticMappingSpec) Clone() StaticMappingSpec {
	m.Zones, m.From = slices.Clone(m.Zones), slices.Clone(m.From)
	return m
}

// Clone returns an independent copy of the NATRuleSpec definition.
func (n NATRuleSpec) Clone() NATRuleSpec {
	n.Tags = slices.Clone(n.Tags)
	n.From, n.To = slices.Clone(n.From), slices.Clone(n.To)
	n.Source, n.Destination = slices.Clone(n.Source), slices.Clone(n.Destination)
	n.Services = slices.Clone(n.Services)
	n.TranslatedSource.Addresses = slices.Clone(n.TranslatedSource.Addresses)
	n.TranslatedDestination.Addresses = slices.Clone(n.TranslatedDestination.Addresses)
	n.Conditions = cloneConditions(n.Conditions)
	return n
}

// Clone returns an independent copy of the PolicyRoute definition.
func (p PolicyRoute) Clone() PolicyRoute {
	p.Source, p.Destination = slices.Clone(p.Source), slices.Clone(p.Destination)
	p.Services, p.Conditions = slices.Clone(p.Services), cloneConditions(p.Conditions)
	p.ReturnNextHops = slices.Clone(p.ReturnNextHops)
	return p
}

// Clone returns an independent copy of the Interface definition.
func (i Interface) Clone() Interface {
	i.Addresses, i.AddressObjects = slices.Clone(i.Addresses), slices.Clone(i.AddressObjects)
	return i
}

// Clone returns a rule with independent selectors, conditions and treatment.
func (r SecurityRuleSpec) Clone() SecurityRuleSpec {
	r.Tags = slices.Clone(r.Tags)
	r.From, r.To = slices.Clone(r.From), slices.Clone(r.To)
	r.Source, r.Destination = slices.Clone(r.Source), slices.Clone(r.Destination)
	r.Services = slices.Clone(r.Services)
	r.ServiceEntries = slices.Clone(r.ServiceEntries)
	r.InvalidServices = slices.Clone(r.InvalidServices)
	r.Conditions = cloneConditions(r.Conditions)
	r.Inspection = slices.Clone(r.Inspection)
	r.Handling = slices.Clone(r.Handling)
	return r
}

func cloneConditions(conds []Condition) []Condition {
	return cloneEach(conds, func(c Condition) Condition {
		c.Values = slices.Clone(c.Values)
		return c
	})
}
