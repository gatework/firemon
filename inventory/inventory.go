package inventory

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/query"
)

// ErrDuplicate reports two members with the same name.
var ErrDuplicate = errors.New("inventory: duplicate firewall name")

// Member is one firewall of the inventory.
type Member struct {
	Name string
	// Cluster groups HA members that share configuration; empty means the
	// member is its own cluster. A cluster is evaluated and planned once,
	// on its first member by name.
	Cluster  string
	Firewall *firemon.Firewall
	// Naming is the vendor naming policy for planned objects.
	Naming design.Naming
	// Active marks the cluster member evaluated and planned on; without
	// one, the first member by name is.
	Active bool
	// RoleDeclared means the inventory explicitly identifies the member
	// as active (Active is true) or backup (Active is false).
	RoleDeclared bool
	// HA identifies an explicitly configured HA member even when the peer
	// and cluster name are absent from the inventory.
	HA bool
	// Host is the management address, for naming the device to operators.
	Host string
	// Evidence identifies the configuration supplied for this member.
	Evidence Evidence
	// Capabilities are what the vendor's rules express (validity windows,
	// inline entries), for the planner.
	Capabilities firemon.Capabilities
}

// Protection declares networks a firewall protects, optionally behind one
// of its zones (the protected networks of an operator inventory).
type Protection struct {
	Firewall string
	// VirtualRouter selects the protected routing context. Empty selects the device default.
	VirtualRouter string
	Zone          string
	Networks      []netip.Prefix
	Exclude       []netip.Prefix
}

// ZoneBinding binds networks to a zone of a firewall. Protected bindings
// are the networks the firewall protects: a request whose source or
// destination falls in them crosses it. Every binding, protected or not,
// tells which zone an address is in on that firewall, for example
// untrust = 0.0.0.0/0.
type ZoneBinding struct {
	Firewall string
	// VirtualRouter scopes the binding to one routing context. Empty selects the device default.
	VirtualRouter string
	Zone          string
	Networks      []netip.Prefix
	Exclude       []netip.Prefix
	Protected     bool
}

// Options configures an Inventory. The zero value evaluates at time.Now
// and derives every ownership from routing.
type Options struct {
	Now func() time.Time
	// Protections are the declared protected networks; members of clusters
	// without any are owned by routing instead.
	Protections []Protection
	// Zones bind networks to zones; the protected ones are protections.
	Zones []ZoneBinding
}

// Inventory is an immutable set of firewalls, safe for concurrent use.
type Inventory struct {
	members []member
	claims  []claim
	// unselectedClaims indexes only non-default, undeclared routing contexts.
	unselectedClaims []int
	// bindings are each cluster's zone bindings, longest prefix first.
	bindings  map[routingContext][]binding
	byAddress map[netip.Addr][]gateway // data-plane address -> receiving interfaces
	now       func() time.Time
	// opts and given are what New was called with, for Applied.
	opts  Options
	given []Member
}

type routingContext struct {
	cluster, vr string
}

type gateway struct {
	routingContext
	iface, zone string
}

func (m *member) context(vr string) routingContext {
	return routingContext{m.cluster, cmp.Or(vr, m.fw.Semantics().DefaultVirtualRouter)}
}

type member struct {
	name, cluster string
	host          string
	evidence      Evidence
	caps          firemon.Capabilities
	active, ha    bool
	roleDeclared  bool
	fw            *firemon.Firewall
	engine        *query.Engine
	planner       *design.Planner
	naming        design.Naming
}

// New returns an inventory of members. Members are ordered by name;
// protections must name known members.
func New(members []Member, opts Options) (*Inventory, error) {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	inv := &Inventory{now: now, byAddress: map[netip.Addr][]gateway{}, opts: opts, given: slices.Clone(members)}
	for _, m := range members {
		if slices.ContainsFunc(inv.members, func(x member) bool { return x.name == m.Name }) {
			return nil, fmt.Errorf("%w: %q", ErrDuplicate, m.Name)
		}
		ev, err := m.evidence()
		if err != nil {
			return nil, err
		}
		inv.members = append(inv.members, member{
			name: m.Name, cluster: cmp.Or(m.Cluster, m.Name), fw: m.Firewall, active: m.Active, host: m.Host, caps: m.Capabilities,
			evidence: ev, ha: m.RoleDeclared || m.HA || m.Cluster != "" || m.Active || m.Firewall.HAEnabled(), roleDeclared: m.RoleDeclared,
			engine:  query.New(m.Firewall, query.Options{Now: now}),
			planner: design.New(m.Firewall, design.Options{Now: now, Naming: m.Naming, Capabilities: m.Capabilities}),
			naming:  m.Naming,
		})
	}
	slices.SortFunc(inv.members, func(a, b member) int { return cmp.Compare(a.name, b.name) })
	for _, m := range inv.members {
		if inv.primary(m.cluster).name != m.name {
			continue
		}
		for _, ifc := range m.fw.Interfaces() {
			if ifc.Management || ifc.Zone == "" {
				continue
			}
			next := gateway{routingContext: m.context(ifc.VirtualRouter), iface: ifc.Name, zone: ifc.Zone}
			for _, p := range ifc.Addresses {
				if !slices.Contains(inv.byAddress[p.Addr()], next) {
					inv.byAddress[p.Addr()] = append(inv.byAddress[p.Addr()], next)
				}
			}
		}
	}
	protections := slices.Clone(opts.Protections)
	for _, z := range opts.Zones {
		if z.Protected {
			protections = append(protections, Protection{Firewall: z.Firewall, VirtualRouter: z.VirtualRouter, Zone: z.Zone, Networks: z.Networks, Exclude: z.Exclude})
		}
	}
	claims, err := inv.buildClaims(protections)
	if err != nil {
		return nil, err
	}
	inv.claims = claims
	inv.unselectedClaims = unselectedClaimIndices(claims)
	if inv.bindings, err = inv.buildBindings(protections, opts.Zones); err != nil {
		return nil, err
	}
	return inv, nil
}

// Clusters returns the cluster names in order.
func (inv *Inventory) Clusters() []string {
	var out []string
	for _, m := range inv.members {
		if !slices.Contains(out, m.cluster) {
			out = append(out, m.cluster)
		}
	}
	return out
}

// Firewall returns the firewall a cluster is evaluated on, or nil.
func (inv *Inventory) Firewall(cluster string) *firemon.Firewall {
	if m := inv.primary(cluster); m != nil {
		return m.fw
	}
	return nil
}

// MemberFirewall returns one physical member's model, or nil when absent.
func (inv *Inventory) MemberFirewall(name string) *firemon.Firewall {
	if m := inv.memberNamed(name); m != nil {
		return m.fw
	}
	return nil
}

// Primary returns the name of the member a cluster is evaluated and
// changed on: its active member, else the first by name.
func (inv *Inventory) Primary(cluster string) string {
	if m := inv.primary(cluster); m != nil {
		return m.name
	}
	return ""
}

// Members returns the names of a cluster's members.
func (inv *Inventory) Members(cluster string) []string { return inv.clusterMembers(cluster) }

// primary returns the member a cluster is evaluated on.
func (inv *Inventory) primary(cluster string) *member {
	i := slices.IndexFunc(inv.members, func(m member) bool { return m.cluster == cluster && m.active })
	if i < 0 {
		i = slices.IndexFunc(inv.members, func(m member) bool { return m.cluster == cluster })
	}
	if i < 0 {
		return nil
	}
	return &inv.members[i]
}

func (inv *Inventory) memberNamed(name string) *member {
	i := slices.IndexFunc(inv.members, func(m member) bool { return m.name == name })
	if i < 0 {
		return nil
	}
	return &inv.members[i]
}

// clusterMembers lists the member names of a cluster.
func (inv *Inventory) clusterMembers(cluster string) []string {
	var out []string
	for _, m := range inv.members {
		if m.cluster == cluster {
			out = append(out, m.name)
		}
	}
	return out
}

func (inv *Inventory) contextOf(name, vr string) (routingContext, error) {
	m := inv.memberNamed(name)
	if m == nil {
		return routingContext{}, fmt.Errorf("inventory: binding for unknown firewall %q", name)
	}
	m = inv.primary(m.cluster)
	if _, ok := m.fw.RoutingTable(vr); vr != "" && !ok {
		return routingContext{}, fmt.Errorf("inventory: %s: unknown virtual router %q", name, vr)
	}
	return m.context(vr), nil
}
