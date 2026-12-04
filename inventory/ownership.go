package inventory

import (
	"cmp"
	"net/netip"
	"slices"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// Ownership tells how a firewall came to own addresses.
type Ownership uint8

// Ownerships, from most to least authoritative.
const (
	OwnershipUnset Ownership = iota
	// OwnershipDeclared comes from the protected networks of the inventory.
	OwnershipDeclared
	// OwnershipDerived comes from the firewall's own non-default routes.
	OwnershipDerived
	// OwnershipTransit marks a firewall the traffic reaches through route
	// next hops without owning either end.
	OwnershipTransit
	// OwnershipZones marks the only firewall of an inventory evaluated for
	// traffic it does not route, because the request names both zones (a
	// transparent firewall bridges it).
	OwnershipZones
)

// String returns the ownership name.
func (o Ownership) String() string {
	switch o {
	case OwnershipUnset:
		return "unset"
	case OwnershipDeclared:
		return "declared"
	case OwnershipDerived:
		return "derived"
	case OwnershipTransit:
		return "transit"
	case OwnershipZones:
		return "zones"
	default:
		return "invalid"
	}
}

// MarshalText implements encoding.TextMarshaler.
func (o Ownership) MarshalText() ([]byte, error) { return []byte(o.String()), nil }

// claim is one cluster's claim on addresses.
type claim struct {
	routingContext
	zone        string
	unqualified bool // selectable without a requested VR
	set         traffic.AddressSet
	bits        int
	ownership   Ownership
}

// owned is a part of an address set and its owner, with the networks of
// the claims that gave it.
type owned struct {
	cluster, zone, vr string
	otherVR           string // equal ownership of the same addresses in another routing context
	set               traffic.AddressSet
	ownership         Ownership
	networks          []string
	unselected        []owned // candidate contexts only on an otherwise unowned remainder
}

// buildClaims turns declared protections into claims and, for clusters
// without declarations, derives claims from non-default routes.
func (inv *Inventory) buildClaims(protections []Protection) ([]claim, error) {
	declared := map[routingContext][]string{}
	var out []claim
	for _, p := range protections {
		ctx, err := inv.contextOf(p.Firewall, p.VirtualRouter)
		if err != nil {
			return nil, err
		}
		zones := declared[ctx]
		if p.Zone != "" && !slices.Contains(zones, p.Zone) {
			zones = append(zones, p.Zone)
		}
		declared[ctx] = zones
		excluded := traffic.NewAddressSet(p.Exclude...)
		for _, n := range p.Networks {
			set := traffic.NewAddressSet(n).Subtract(excluded)
			out = append(out, claim{routingContext: ctx, zone: p.Zone, set: set, bits: n.Bits(), ownership: OwnershipDeclared, unqualified: true})
		}
	}
	for _, m := range inv.members {
		if inv.primary(m.cluster).name != m.name {
			continue
		}
		out = append(out, inv.derivedClaims(m, declared)...)
	}
	// Declared claims win over derived ones; within each, longest prefix.
	slices.SortStableFunc(out, func(a, b claim) int {
		return cmp.Or(cmp.Compare(a.ownership, b.ownership), cmp.Compare(b.bits, a.bits), cmp.Compare(a.cluster, b.cluster), cmp.Compare(a.vr, b.vr), cmp.Compare(a.zone, b.zone))
	})
	return out, nil
}

func (inv *Inventory) derivedClaims(m member, declared map[routingContext][]string) []claim {
	var out []claim
	for _, vr := range m.fw.VirtualRouters() {
		ctx := m.context(vr)
		zones, isDeclared := declared[ctx]
		if isDeclared && len(zones) == 0 {
			continue
		}
		table, _ := m.fw.RoutingTable(vr)
		egress, _ := table.Lookup(traffic.AnyAddress())
		for _, e := range egress {
			b := e.Route.Destination.Bits()
			if b == 0 || e.Interface == "" || inv.towardOther(m.cluster, e.NextHop) || managementPort(m.fw, e.Interface) {
				continue
			}
			if isDeclared && !slices.Contains(zones, e.Zone) {
				continue
			}
			out = append(out, claim{routingContext: ctx, zone: e.Zone, set: e.Addresses, bits: b, ownership: OwnershipDerived,
				unqualified: vr == m.fw.Semantics().DefaultVirtualRouter || isDeclared})
		}
	}
	return out
}

// owners splits s by owner. Claims of equal rank and prefix length that
// belong to different clusters share the addresses; ambiguous reports them.
func (inv *Inventory) owners(s traffic.AddressSet, vr string) (parts []owned, unowned traffic.AddressSet, ambiguous []string) {
	remaining := s
	for i := 0; i < len(inv.claims) && !remaining.IsEmpty(); {
		j := i
		var matched []owned
		var taken, shared traffic.AddressSet
		for ; j < len(inv.claims) && inv.claims[j].ownership == inv.claims[i].ownership && inv.claims[j].bits == inv.claims[i].bits; j++ {
			c := inv.claims[j]
			if vr == "" && !c.unqualified || vr != "" && c.vr != vr {
				continue
			}
			hit := remaining.Intersect(c.set)
			if hit.IsEmpty() {
				continue
			}
			matched = appendOwned(matched, owned{cluster: c.cluster, vr: c.vr, zone: c.zone, set: hit, ownership: c.ownership, networks: []string{c.set.String()}})
			taken = taken.Union(hit)
		}
		parts, shared = distinguishOwners(parts, matched)
		if !shared.IsEmpty() {
			ambiguous = append(ambiguous, shared.String())
		}
		remaining = remaining.Subtract(taken)
		i = j
	}
	return parts, remaining, ambiguous
}

// unclaimed preserves evidence from other VRs only for addresses left after
// all eligible claims. A candidate cannot establish a crossing by itself.
func (inv *Inventory) unclaimed(remaining traffic.AddressSet, vr string) owned {
	o := owned{set: remaining}
	if vr != "" || remaining.IsEmpty() {
		return o
	}
	for _, i := range inv.unselectedClaims {
		c := inv.claims[i]
		if hit := remaining.Intersect(c.set); !hit.IsEmpty() {
			o.unselected = appendOwned(o.unselected, owned{cluster: c.cluster, vr: c.vr, zone: c.zone, set: hit, ownership: c.ownership})
		}
	}
	return o
}

// unselectedClaimIndices avoids scanning the default VR for each external endpoint.
func unselectedClaimIndices(claims []claim) []int {
	var indices []int
	for i, c := range claims {
		if !c.unqualified {
			indices = append(indices, i)
		}
	}
	return indices
}

func (o owned) withoutCandidates() traffic.AddressSet {
	rest := o.set
	for _, c := range o.unselected {
		rest = rest.Subtract(c.set)
	}
	return rest
}

// distinguishOwners isolates same-device VR conflicts from independently owned addresses.
func distinguishOwners(parts, matched []owned) ([]owned, traffic.AddressSet) {
	var shared traffic.AddressSet
	for _, o := range matched {
		for _, other := range matched {
			if other.cluster != o.cluster {
				shared = shared.Union(other.set.Intersect(o.set))
				continue
			}
			if other.vr == o.vr {
				continue
			}
			overlap := other.set.Intersect(o.set)
			if !overlap.IsEmpty() {
				conflict := o
				conflict.set, conflict.otherVR = overlap, other.vr
				parts = appendOwned(parts, conflict)
				o.set = o.set.Subtract(overlap)
			}
		}
		if !o.set.IsEmpty() {
			parts = appendOwned(parts, o)
		}
	}
	return parts, shared
}

// appendOwned merges a part into an existing part of the same owner and zone.
func appendOwned(parts []owned, o owned) []owned {
	i := slices.IndexFunc(parts, func(p owned) bool {
		return p.cluster == o.cluster && p.vr == o.vr && p.otherVR == o.otherVR && p.zone == o.zone && p.ownership == o.ownership
	})
	if i < 0 {
		return append(parts, o)
	}
	parts[i].set = parts[i].set.Union(o.set)
	for _, n := range o.networks {
		if !slices.Contains(parts[i].networks, n) {
			parts[i].networks = append(parts[i].networks, n)
		}
	}
	return parts
}

// towardOther reports whether hop is an interface address of another
// cluster of the inventory: networks behind it belong to that cluster or
// further, not to the one routing to it.
func (inv *Inventory) towardOther(cluster string, hop netip.Addr) bool {
	if !hop.IsValid() {
		return false
	}
	return slices.ContainsFunc(inv.byAddress[hop], func(g gateway) bool { return g.cluster != cluster })
}

// managementPort reports an out-of-band management interface: the networks
// it reaches are where the device is managed from, not traffic it inspects.
func managementPort(fw *firemon.Firewall, name string) bool {
	i, ok := fw.Interface(name)
	return ok && i.Management
}
