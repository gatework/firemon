package design

import "slices"

// cloneChanges separates mutable plan output and caller-owned configurations.
// Changes that only carry values need no additional copy.
func cloneChanges(src []Change) []Change {
	out := slices.Clone(src)
	for i, ch := range out {
		out[i] = cloneChange(ch)
	}
	return out
}

func cloneChange(ch Change) Change {
	switch c := ch.(type) {
	case AddRule:
		c.Rule = c.Rule.Clone()
		return c
	case DeleteRule:
		c.Rule = c.Rule.Clone()
		return c
	case ExtendRule:
		c.Names = slices.Clone(c.Names)
		return c
	case ReduceRule:
		c.Names = slices.Clone(c.Names)
		return c
	case AddNAT:
		c.Rule = c.Rule.Clone()
		return c
	case AddStaticNAT:
		c.Mapping = c.Mapping.Clone()
		return c
	default:
		return cloneObjectChange(ch)
	}
}

func cloneObjectChange(ch Change) Change {
	switch c := ch.(type) {
	case AddAddress:
		c.Address = c.Address.Clone()
		return c
	case DeleteAddress:
		c.Address = c.Address.Clone()
		return c
	case AddAddressGroup:
		c.Group = c.Group.Clone()
		return c
	case DeleteAddressGroup:
		c.Group = c.Group.Clone()
		return c
	case AddService:
		c.Service = c.Service.Clone()
		return c
	case DeleteService:
		c.Service = c.Service.Clone()
		return c
	case AddServiceGroup:
		c.Group = c.Group.Clone()
		return c
	case DeleteServiceGroup:
		c.Group = c.Group.Clone()
		return c
	case AddSchedule:
		c.Schedule = c.Schedule.Clone()
		return c
	case DeleteSchedule:
		c.Schedule = c.Schedule.Clone()
		return c
	case AddInterface:
		c.Interface = c.Interface.Clone()
		return c
	case AddZone:
		c.Interfaces = slices.Clone(c.Interfaces)
		return c
	case AddRoute:
		c.Route = c.Route.Clone()
		return c
	case AddPolicyRoute:
		c.Route = c.Route.Clone()
		return c
	default:
		return ch
	}
}

func cloneSearches(src []CandidateSearch) []CandidateSearch {
	out := slices.Clone(src)
	for i := range out {
		out[i].Candidates = slices.Clone(out[i].Candidates)
	}
	return out
}

func cloneNATOutcome(n *NATOutcome) *NATOutcome {
	if n == nil {
		return nil
	}
	out := *n
	out.Existing = slices.Clone(out.Existing)
	return &out
}
