package access

import (
	"net/netip"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// These projections are only for highlighting individual configured values.
// Packet-level claims use MatchedRequests, preserving correlated tuples and
// the original client addresses even when the policy sees translated traffic.
type operandMatch struct {
	src, dst addressMatch
	service  traffic.ServiceSet
	apps     map[string]traffic.ServiceSet
}

type addressMatch struct {
	ips traffic.AddressSet
	// A pattern or installed DNS record is tied to the actual decision's
	// addresses, so a sibling's exclusions cannot credit the wrong member.
	names    map[string]traffic.AddressSet
	excluded traffic.AddressSet
}

func decidedSpaces(c inventory.Crossing) map[string]operandMatch {
	matches := make(map[string]operandMatch)
	if c.Incomplete {
		return matches
	}
	for _, p := range c.Paths {
		if !establishedPath(&p) {
			continue
		}
		for _, d := range p.Decisions {
			if !establishedDecision(d) {
				continue
			}
			m := matches[d.Rule.ID()]
			m.record(&p, d)
			matches[d.Rule.ID()] = m
		}
	}
	return matches
}

func (m *operandMatch) record(p *query.Path, d query.Decision) {
	for _, s := range d.Space.Spaces() {
		m.src.add(s.Src, p.DeviceDNS)
		if p.Domain == "" || p.DomainResolved {
			m.dst.add(s.Dst, p.DeviceDNS)
		}
		for _, pattern := range d.Rule.MatchingDomainPatterns(p.Domain, s.Dst) {
			m.dst.name(pattern, s.Dst)
		}
		m.service = m.service.Union(s.Service)
		if p.Application != "" && !p.AppInferred {
			if m.apps == nil {
				m.apps = make(map[string]traffic.ServiceSet)
			}
			members := p.AppFamily
			if len(members) == 0 {
				members = []string{p.Application}
			}
			for _, member := range members {
				app := strings.ToLower(member)
				m.apps[app] = m.apps[app].Union(s.Service)
			}
		}
	}
}

func (m *addressMatch) add(set traffic.AddressSet, records []firemon.DeviceDNSRecord) {
	m.ips = m.ips.Union(set)
	for _, rec := range records {
		for _, ip := range rec.Addresses {
			ip = ip.Unmap()
			if set.Contains(ip) {
				m.name(rec.Name, traffic.NewAddressSet(netip.PrefixFrom(ip, ip.BitLen())))
			}
		}
	}
}

func (m *addressMatch) name(pattern string, set traffic.AddressSet) {
	if m.names == nil {
		m.names = make(map[string]traffic.AddressSet)
	}
	key := traffic.NormalizeDomain(pattern)
	m.names[key] = m.names[key].Union(set)
}

// A group's exclusions apply after it inherits its members. Carry them
// down this branch only, before projecting IPv6 selectors onto IPv4.
func (m *addressMatch) restrict(entries []firemon.AddressEntry) addressMatch {
	branch := *m
	for _, e := range entries {
		if !e.Exclude {
			continue
		}
		s, ok := e.Set()
		if !ok {
			return addressMatch{} // unknown subtraction
		}
		branch.excluded = branch.excluded.Union(s)
	}
	return branch
}

func (m *addressMatch) matches(e firemon.AddressEntry, semantics firemon.Semantics) bool {
	if e.Exclude {
		return false
	}
	if e.Kind == firemon.AddressKindFQDN {
		return !m.names[traffic.NormalizeDomain(e.FQDN)].Subtract(m.excluded).IsEmpty()
	}
	set, ok := e.Set()
	return ok && semantics.PolicyAddresses(set.Subtract(m.excluded)).Overlaps(m.ips)
}

func (o *Object) value(value string, matched bool) {
	o.Values = append(o.Values, value)
	if matched {
		o.Matched = true
		o.MatchedValues = append(o.MatchedValues, value)
	}
}

func (o *Object) member(child Object) {
	o.Members = append(o.Members, child)
	o.Matched = o.Matched || child.Matched
}
