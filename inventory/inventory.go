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
	"github.com/gatework/firemon/traffic"
)

// ErrDuplicate reports two members with the same name.
var ErrDuplicate = errors.New("inventory: duplicate firewall name")

// Member is one firewall of the inventory.
type Member struct {
	// DeviceDNS is this member’s observed cache. Client DNS answers belong on query.Request.
	DeviceDNS []firemon.DeviceDNSRecord
	Name      string
	// ID identifies the physical device in the source inventory.
	ID string
	// Cluster groups HA members that share configuration; empty means the
	// member is its own cluster. The roster selects one member for policy.
	Cluster  string
	Firewall *firemon.Firewall
	// Naming is the vendor naming policy for planned objects.
	Naming design.Naming
	// DeclaredRole selects this member's role in the management topology.
	DeclaredRole MemberRole
	// DeclaredOwnershipOnly restricts endpoint ownership to inventory protections.
	DeclaredOwnershipOnly bool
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
	// ExcludePeers omits this protection when the opposite endpoint belongs to these networks.
	ExcludePeers []netip.Prefix
}

// ZoneBinding binds networks to a zone of a firewall. Protected bindings
// are the networks the firewall protects: a request whose source or
// destination falls in them crosses it. Every binding, protected or not,
// tells which zone an address is in on that firewall, for example
// untrust = 0.0.0.0/0.
type ZoneBinding struct {
	// ForProtectedZone limits the peer exclusion to one protected zone in this context.
	ForProtectedZone string
	Firewall         string
	// VirtualRouter scopes the binding to one routing context. Empty selects the device default.
	VirtualRouter string
	Zone          string
	Networks      []netip.Prefix
	Exclude       []netip.Prefix
	// ExcludePeers omits this protection when the opposite endpoint belongs to these networks.
	ExcludePeers []netip.Prefix
	Protected    bool
}

// CoverageGap identifies missing member evidence or interpretation context.
// A gap with neither Member nor ClusterID applies to the whole inventory.
type CoverageGap struct {
	ClusterID     string   `json:"cluster_id,omitempty"`
	Member        string   `json:"member,omitempty"`
	Reason        string   `json:"reason"`
	VirtualSystem string   `json:"virtual_system,omitempty"`
	Evidence      Evidence `json:"evidence,omitzero"`
	Detail        string   `json:"detail,omitempty"`
}

// MissingActiveMember is the coverage gap for a roster without a declared primary.
const MissingActiveMember = "missing_active_member"

// IncompleteConfiguration identifies an incompletely interpreted configuration view.
const IncompleteConfiguration = "incomplete_configuration"

// Options configures an Inventory. The zero value evaluates at time.Now
// and derives every ownership from routing.
type Options struct {
	// ExpectedMembers includes members that have no configuration in this read.
	ExpectedMembers []Membership
	// Live selects the active member of an HA group from the same read's observations.
	Live bool
	// SealedRoles selects the active member from a historical collection's observations.
	SealedRoles bool
	// CoverageGaps travel with the inventory so an absent member cannot be
	// mistaken for a fully assessed firewall fleet.
	CoverageGaps []CoverageGap
	// IgnoreOwnershipRoutes skips only the named routing prefixes when inferring owners.
	IgnoreOwnershipRoutes []netip.Prefix
	// ExcludeRouteOwnership lists prefixes for which reachability cannot establish ownership.
	ExcludeRouteOwnership []netip.Prefix
	Now                   func() time.Time
	// Protections are the declared protected networks; members of clusters
	// without any are owned by routing instead.
	Protections []Protection
	// Zones bind networks to zones; the protected ones are protections.
	Zones []ZoneBinding
}

// The inventory can be replayed long after the caller reuses its topology
// buffers. Own both the declarations and every nested prefix list.
func (o Options) clone() Options {
	o.CoverageGaps = slices.Clone(o.CoverageGaps)
	o.ExpectedMembers = slices.Clone(o.ExpectedMembers)
	o.IgnoreOwnershipRoutes = slices.Clone(o.IgnoreOwnershipRoutes)
	o.ExcludeRouteOwnership = slices.Clone(o.ExcludeRouteOwnership)
	o.Protections = slices.Clone(o.Protections)
	for i := range o.Protections {
		p := &o.Protections[i]
		p.Networks, p.Exclude, p.ExcludePeers = slices.Clone(p.Networks), slices.Clone(p.Exclude), slices.Clone(p.ExcludePeers)
	}
	o.Zones = slices.Clone(o.Zones)
	for i := range o.Zones {
		z := &o.Zones[i]
		z.Networks, z.Exclude, z.ExcludePeers = slices.Clone(z.Networks), slices.Clone(z.Exclude), slices.Clone(z.ExcludePeers)
	}
	return o
}

// Inventory is an immutable set of firewalls, safe for concurrent use.
type Inventory struct {
	roster            *Roster
	byName            map[string]*member
	policyMembers     []*member
	protectedClusters map[string]bool
	claims            []claim
	peerSets          []traffic.AddressSet
	// unselectedClaims indexes only non-default, undeclared routing contexts.
	unselectedClaims []int
	// bindings are each cluster's zone bindings, longest prefix first.
	bindings  map[routingContext][]binding
	byAddress map[netip.Addr][]gateway // data-plane address -> receiving interfaces
	now       func() time.Time
	fixedAt   time.Time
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
	name, cluster         string
	clusterID             string
	host                  string
	evidence              Evidence
	caps                  firemon.Capabilities
	ha                    bool
	declaredOwnershipOnly bool
	fw                    *firemon.Firewall
	engine                *query.Engine
	naming                design.Naming
}

// New returns an inventory of members. Members are ordered by name;
// protections must name known members.
func New(members []Member, opts Options) (*Inventory, error) {
	opts = opts.clone()
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	declarations := slices.Clone(opts.ExpectedMembers)
	positions := make(map[string]int, len(declarations))
	for i, d := range declarations {
		if _, ok := positions[d.Name]; ok {
			return nil, fmt.Errorf("%w: %q", ErrDuplicate, d.Name)
		}
		positions[d.Name] = i
	}
	loaded := make(map[string]bool, len(members))
	for _, m := range members {
		if loaded[m.Name] {
			return nil, fmt.Errorf("%w: %q", ErrDuplicate, m.Name)
		}
		loaded[m.Name] = true
		entry := Membership{Name: m.Name, Cluster: m.Cluster, DeclaredRole: m.DeclaredRole, DeviceID: m.ID, Host: m.Host}
		if i, ok := positions[m.Name]; ok {
			previous := declarations[i]
			if previous.Cluster != entry.Cluster || previous.DeclaredRole != entry.DeclaredRole ||
				(previous.DeviceID != "" && entry.DeviceID != "" && previous.DeviceID != entry.DeviceID) {
				return nil, fmt.Errorf("inventory: observation and roster differ for member %q", m.Name)
			}
			declarations[i].DeviceID = cmp.Or(previous.DeviceID, m.ID)
			declarations[i].Host = cmp.Or(previous.Host, m.Host)
		} else {
			declarations = append(declarations, entry)
		}
	}
	roster, err := NewRoster(declarations)
	if err != nil {
		return nil, err
	}
	inv := &Inventory{roster: roster, byName: make(map[string]*member, len(members)), now: now, byAddress: map[netip.Addr][]gateway{}, opts: opts, given: slices.Clone(members)}
	for i, m := range members {
		records := slices.Clone(m.DeviceDNS)
		for j := range records {
			records[j].Addresses = slices.Clone(records[j].Addresses)
		}
		inv.given[i].DeviceDNS = records
		ev, err := m.evidence()
		if err != nil {
			return nil, err
		}
		inv.byName[m.Name] = &member{
			name: m.Name, cluster: cmp.Or(m.Cluster, m.Name), clusterID: m.Cluster, fw: m.Firewall, host: m.Host, caps: m.Capabilities,
			evidence: ev, ha: m.DeclaredRole != RoleUnspecified || m.HA || m.Cluster != "" || m.Firewall.HAEnabled(), declaredOwnershipOnly: m.DeclaredOwnershipOnly,
			engine: query.New(m.Firewall, query.Options{Now: now, DeviceDNS: m.DeviceDNS}),
			naming: m.Naming,
		}
	}
	inv.selectPolicyMembers()
	inv.indexGateways()
	if err := inv.indexOwnership(); err != nil {
		return nil, err
	}
	return inv, nil
}

// At returns an inventory whose policy, DNS and planning clocks are fixed
// to one instant. Zero selects the current time from this inventory's clock.
func (inv *Inventory) At(at time.Time) (*Inventory, time.Time, error) {
	if at.IsZero() {
		at = inv.now()
	}
	if at.IsZero() {
		return nil, time.Time{}, errors.New("inventory: missing observation time")
	}
	// All indexes are immutable. Bind time at the query and planner
	// boundaries without rebuilding the fleet for each ticket.
	fixed := *inv
	fixed.fixedAt = at
	fixed.now = func() time.Time { return at }
	fixed.opts.Now = fixed.now
	return &fixed, at, nil
}

// CoverageGaps returns unavailable member and cluster evidence.
func (inv *Inventory) CoverageGaps() []CoverageGap { return slices.Clone(inv.opts.CoverageGaps) }

// Roster returns the physical membership, including non-evaluated backups.
func (inv *Inventory) Roster() *Roster { return inv.roster }

// Clusters returns the clusters with a member eligible for policy evaluation.
func (inv *Inventory) Clusters() []string {
	var out []string
	for _, m := range inv.policyMembers {
		out = append(out, m.cluster)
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
	if m := inv.byName[name]; m != nil {
		return m.fw
	}
	return nil
}

// Primary returns the name of the member a cluster is evaluated and
// changed on, or empty when the roster has no eligible member.
func (inv *Inventory) Primary(cluster string) string {
	if m := inv.primary(cluster); m != nil {
		return m.name
	}
	return ""
}

// Members returns the names of a cluster's members.
func (inv *Inventory) Members(cluster string) []string { return inv.clusterMembers(cluster) }

// indexOwnership builds route claims and zone bindings for policy members.
func (inv *Inventory) indexOwnership() error {
	// Physical observations of a backup remain available to catalog and zone
	// analysis. Its declarations cannot establish a policy path on their own.
	unavailable := func(name string) bool {
		g := inv.roster.byName[name]
		return g != nil && (inv.byName[g.primary] == nil || inv.byName[name] == nil)
	}
	protections := slices.Clone(inv.opts.Protections)
	for _, z := range inv.opts.Zones {
		if !z.Protected && len(z.ExcludePeers) > 0 {
			return fmt.Errorf("inventory: %s zone %s: exclude_peers requires a protected binding", z.Firewall, z.Zone)
		}
		if z.Protected {
			protections = append(protections, Protection{Firewall: z.Firewall, VirtualRouter: z.VirtualRouter, Zone: z.Zone, Networks: z.Networks, Exclude: z.Exclude, ExcludePeers: z.ExcludePeers})
		}
	}
	inv.protectedClusters = make(map[string]bool)
	for _, p := range protections {
		if m := inv.byName[p.Firewall]; m != nil && len(p.Networks) > 0 {
			inv.protectedClusters[m.cluster] = true
		}
	}
	protections = slices.DeleteFunc(protections, func(p Protection) bool { return unavailable(p.Firewall) })
	zones := slices.DeleteFunc(slices.Clone(inv.opts.Zones), func(z ZoneBinding) bool { return unavailable(z.Firewall) })
	claims, err := inv.buildClaims(protections)
	if err != nil {
		return err
	}
	inv.claims = claims
	inv.unselectedClaims = unselectedClaimIndices(claims)
	if inv.bindings, err = inv.buildBindings(protections, zones); err != nil {
		return err
	}
	return nil
}

func (inv *Inventory) indexGateways() {
	for _, m := range inv.policyMembers {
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
}

func (inv *Inventory) primary(cluster string) *member {
	return inv.byName[inv.roster.Primary(cluster)]
}

// solePolicyMember returns the selected member when the entire physical
// roster is one cluster. Missing active evidence cannot imply a standalone.
func (inv *Inventory) solePolicyMember() *member {
	if len(inv.roster.clusters) != 1 || len(inv.policyMembers) != 1 {
		return nil
	}
	for _, gap := range inv.opts.CoverageGaps {
		if gap.Member != "" || gap.ClusterID != "" {
			return nil
		}
	}
	return inv.policyMembers[0]
}

func (inv *Inventory) clusterMembers(cluster string) []string {
	var out []string
	for _, m := range inv.roster.Members(cluster) {
		out = append(out, m.Name)
	}
	return out
}

func (inv *Inventory) contextOf(name, vr string) (routingContext, error) {
	m := inv.byName[name]
	if m == nil {
		return routingContext{}, fmt.Errorf("inventory: binding for unknown firewall %q", name)
	}
	m = inv.primary(m.cluster)
	if m == nil {
		return routingContext{}, fmt.Errorf("inventory: no policy member for binding on %q", name)
	}
	if _, ok := m.fw.RoutingTable(vr); vr != "" && !ok {
		return routingContext{}, fmt.Errorf("inventory: %s: unknown virtual router %q", name, vr)
	}
	return m.context(vr), nil
}
