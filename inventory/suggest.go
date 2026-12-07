package inventory

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// ZoneSuggestion proposes the networks behind one layer-2 zone of a
// firewall, from the addresses its rules use with that zone: a rule from
// the zone names sources on its side, a rule to it destinations. It is a
// proposal for an operator to confirm into the inventory, never used on
// its own.
type ZoneSuggestion struct {
	Zone string `json:"zone"`
	// Protected zones get their observed networks; the outside zone the
	// whole address space.
	Protected bool           `json:"protected"`
	Networks  []netip.Prefix `json:"networks"`
	// Evidence counts distinct rules supporting each network, in order.
	Evidence []int `json:"evidence,omitempty"`
}

// Suggestion is the proposal for one firewall.
type Suggestion struct {
	Cluster string   `json:"cluster"`
	Members []string `json:"members"`
	// EvaluatedMember identifies the configuration from which the suggestions were inferred.
	EvaluatedMember string           `json:"evaluated_member"`
	Zones           []ZoneSuggestion `json:"zones,omitempty"`
	// DeclaredRoles contains the roles explicitly recorded in the topology.
	DeclaredRoles map[string]MemberRole `json:"-"`
	// Confidence is "high" when the protected side's networks are not
	// also seen on the outside, "low" when they are, "none" without
	// evidence.
	Confidence string `json:"confidence"`
}

// suggestBits is the prefix length observed addresses are summarized to:
// sites allocate internal networks in /16 blocks far more often than not.
const suggestBits = 16

// minEvidence is how many distinct rules a network needs to be proposed,
// and the share of the busiest network it must reach.
const (
	minEvidence = 2
	minShare    = 0.1
)

// SuggestZones proposes zone bindings for the clusters that bridge traffic
// and declare no networks, in cluster order.
func (inv *Inventory) SuggestZones() []Suggestion {
	out := []Suggestion{}
	for _, cluster := range inv.roster.clusters {
		group := inv.roster.groups[cluster]
		m := inv.primary(cluster)
		if m == nil {
			// A standby can provide zone evidence without supplying policy.
			for _, entry := range group.members {
				if m = inv.byName[entry.Name]; m != nil {
					break
				}
			}
		}
		if m == nil || !m.fw.Bridges() || inv.declared(cluster) {
			continue
		}
		s := suggestFor(m.fw)
		s.Cluster, s.EvaluatedMember = cluster, m.name
		s.DeclaredRoles = make(map[string]MemberRole)
		for _, peer := range group.members {
			s.Members = append(s.Members, peer.Name)
			if peer.DeclaredRole != RoleUnspecified {
				s.DeclaredRoles[peer.Name] = peer.DeclaredRole
			}
		}
		out = append(out, s)
	}
	return out
}

// suggestFor proposes one firewall's layer-2 zone bindings.
func suggestFor(fw *firemon.Firewall) Suggestion {
	zones := bridgeZones(fw)
	seen := observed(fw, zones)
	outside := outsideZones(zones, seen)
	s := Suggestion{Confidence: "none"}
	for _, z := range zones {
		if slices.Contains(outside, z) {
			s.Zones = append(s.Zones, ZoneSuggestion{Zone: z, Networks: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}})
			continue
		}
		zs := ZoneSuggestion{Zone: z, Protected: true}
		for _, n := range busiest(seen[z]) {
			zs.Networks, zs.Evidence = append(zs.Networks, n.p), append(zs.Evidence, n.count)
		}
		s.Zones = append(s.Zones, zs) // without networks: to fill in by hand
	}
	s.Confidence = confidence(s.Zones, outside, seen)
	return s
}

// bridgeZones are the layer-2 zones with interfaces.
func bridgeZones(fw *firemon.Firewall) []string {
	var zones []string
	for _, z := range fw.Zones() {
		if z.Mode == firemon.ZoneModeLayer2 && fw.ZoneInterfaceCount(z.Name) > 0 {
			zones = append(zones, z.Name)
		}
	}
	return zones
}

// observed counts distinct rules per zone and summarized network. A rule
// can name the same network through several addresses or both zone lists.
func observed(fw *firemon.Firewall, zones []string) map[string]map[netip.Prefix]int {
	seen := make(map[string]map[netip.Prefix]int, len(zones))
	for _, z := range zones {
		seen[z] = make(map[netip.Prefix]int)
	}
	type observation struct {
		zone    string
		network netip.Prefix
	}
	inRule := make(map[observation]bool)
	note := func(ruleZones []string, addresses traffic.AddressSet) {
		var prefixes []netip.Prefix
		for _, zone := range ruleZones {
			if seen[zone] == nil {
				continue
			}
			if prefixes == nil {
				prefixes = addresses.Prefixes()
			}
			for _, p := range prefixes {
				if p.Addr().Is4() && p.Bits() >= 8 { // not any, nor a block wider than a site
					inRule[observation{zone, netip.PrefixFrom(p.Addr(), min(p.Bits(), suggestBits)).Masked()}] = true
				}
			}
		}
	}
	for _, r := range fw.Rules() {
		if r.Ignored() {
			continue
		}
		from, to := r.Zones()
		note(from, r.Match().Src)
		note(to, r.Match().Dst)
		for o := range inRule {
			seen[o.zone][o.network]++
		}
		clear(inRule)
	}
	return seen
}

// confidence grades a proposal: none without protected networks, low when
// one of them is also seen on the outside, high otherwise.
func confidence(zones []ZoneSuggestion, outside []string, seen map[string]map[netip.Prefix]int) string {
	grade := "none"
	for _, z := range zones {
		if !z.Protected {
			continue
		}
		for _, n := range z.Networks {
			grade = "high"
			for _, o := range outside {
				for p := range seen[o] {
					if p.Overlaps(n) {
						return "low"
					}
				}
			}
		}
	}
	return grade
}

type counted struct {
	p     netip.Prefix
	count int
}

// busiest are the networks referenced at least minEvidence times and at
// least minShare of the busiest one, most referenced first.
func busiest(m map[netip.Prefix]int) []counted {
	var all []counted
	top := 0
	for p, n := range m {
		all = append(all, counted{p, n})
		top = max(top, n)
	}
	slices.SortFunc(all, func(a, b counted) int { return cmp.Or(cmp.Compare(b.count, a.count), a.p.Compare(b.p)) })
	return slices.DeleteFunc(all, func(c counted) bool { return c.count < minEvidence || float64(c.count) < minShare*float64(top) })
}

// outsideZones are the layer-2 zones facing the rest of the network: those
// named untrust, outside or wan, else the one whose rules name the most
// distinct networks.
func outsideZones(zones []string, seen map[string]map[netip.Prefix]int) []string {
	var out []string
	for _, z := range zones {
		low := strings.ToLower(z)
		if slices.ContainsFunc([]string{"untrust", "outside", "external", "wan", "internet"}, func(w string) bool { return strings.Contains(low, w) }) {
			out = append(out, z)
		}
	}
	if len(out) > 0 || len(zones) == 0 {
		return out
	}
	best := zones[0]
	for _, z := range zones[1:] {
		if len(seen[z]) > len(seen[best]) {
			best = z
		}
	}
	return []string{best}
}
