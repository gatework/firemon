package inventory

import (
	"cmp"
	"errors"
	"fmt"
	"slices"

	"github.com/gatework/firemon"
)

// MemberRole is the HA role declared in the management inventory.
// The role observed on a running firewall is firemon.HARole.
type MemberRole string

// Member roles accepted in a topology declaration.
const (
	RoleUnspecified MemberRole = ""
	RoleActive      MemberRole = "active"
	RoleBackup      MemberRole = "backup"
)

// Valid reports whether the role can appear in the inventory.
func (r MemberRole) Valid() bool {
	return r == RoleUnspecified || r == RoleActive || r == RoleBackup
}

// Membership identifies a physical device independently of its configuration.
// An empty Cluster denotes a standalone device.
type Membership struct {
	Name         string
	Cluster      string
	DeclaredRole MemberRole
	DeviceID     string
	Host         string
	// ObservedHA keeps role evidence for a member in a sealed collection,
	// even if that member's policy configuration was not selected for analysis.
	ObservedHA HAObservation
}

// ClusterName returns the key used for policy evaluation, including standalones.
func (m Membership) ClusterName() string { return cmp.Or(m.Cluster, m.Name) }

type memberGroup struct {
	members         []Membership
	primary         string
	hasDeclaredRole bool
}

// Roster groups the expected physical members before configuration is loaded.
type Roster struct {
	clusters []string
	groups   map[string]*memberGroup
	byName   map[string]*memberGroup
}

// NewRoster groups members by cluster in deterministic member-name order.
// A role-free group uses its first member by name. Once any role is
// declared, only the declared active member may supply policy.
func NewRoster(members []Membership) (*Roster, error) {
	ordered := slices.Clone(members)
	slices.SortFunc(ordered, func(a, b Membership) int { return cmp.Compare(a.Name, b.Name) })
	r := &Roster{groups: make(map[string]*memberGroup), byName: make(map[string]*memberGroup)}
	for _, m := range ordered {
		switch {
		case m.Name == "":
			return nil, errors.New("inventory: member name required")
		case r.byName[m.Name] != nil:
			return nil, fmt.Errorf("%w: %q", ErrDuplicate, m.Name)
		case !m.DeclaredRole.Valid():
			return nil, fmt.Errorf("inventory: %s has invalid HA role %q", m.Name, m.DeclaredRole)
		}
		name := m.ClusterName()
		g := r.groups[name]
		if g == nil {
			g = &memberGroup{}
			r.groups[name] = g
			r.clusters = append(r.clusters, name)
		} else if g.members[0].Cluster != m.Cluster {
			return nil, fmt.Errorf("inventory: %q identifies both a standalone device and a cluster", name)
		}
		if m.DeclaredRole == RoleActive {
			if g.primary != "" {
				return nil, fmt.Errorf("inventory: cluster %s declares both %s and %s active", name, g.primary, m.Name)
			}
			g.primary = m.Name
		}
		g.hasDeclaredRole = g.hasDeclaredRole || m.DeclaredRole != RoleUnspecified
		g.members = append(g.members, m)
		r.byName[m.Name] = g
	}
	for _, g := range r.groups {
		if !g.hasDeclaredRole {
			g.primary = g.members[0].Name
		}
	}
	return r, nil
}

// Clusters returns the physical roster, including groups awaiting active evidence.
func (r *Roster) Clusters() []string { return slices.Clone(r.clusters) }

// Primary returns the selected member name, or empty when no member qualifies.
func (r *Roster) Primary(cluster string) string {
	if g := r.groups[cluster]; g != nil {
		return g.primary
	}
	return ""
}

// PolicyCandidate reports whether to load this member for policy assessment.
// In historical inventories without roles, any available member can supply
// evidence. Inventory selects one from those loaded, in name order.
func (r *Roster) PolicyCandidate(name string) bool {
	g := r.byName[name]
	return g != nil && (!g.hasDeclaredRole || g.primary == name)
}

// Members returns the physical members in name order.
func (r *Roster) Members(cluster string) []Membership {
	if g := r.groups[cluster]; g != nil {
		return slices.Clone(g.members)
	}
	return nil
}

// UnconfirmedHARole identifies a live group without a unique observed active member.
const UnconfirmedHARole = "unconfirmed_ha_role"

func (inv *Inventory) selectPolicyMembers() {
	for _, name := range inv.roster.clusters {
		group := inv.roster.groups[name]
		reason := MissingActiveMember
		if (inv.opts.Live || inv.opts.SealedRoles) && inv.requiresHA(group) {
			group.primary = inv.observedActive(group)
			reason = UnconfirmedHARole
		} else if !group.hasDeclaredRole {
			// Role-free historical inventories can display the observed
			// configuration of their first available member.
			group.primary = ""
			for _, entry := range group.members {
				if inv.byName[entry.Name] != nil {
					group.primary = entry.Name
					break
				}
			}
		}
		if m := inv.primary(name); m != nil {
			inv.policyMembers = append(inv.policyMembers, m)
			continue
		}
		gap := CoverageGap{ClusterID: name, Reason: reason}
		if !slices.ContainsFunc(inv.opts.CoverageGaps, func(existing CoverageGap) bool {
			return existing == gap || reason == MissingActiveMember && existing.ClusterID == name && existing.Member != ""
		}) {
			inv.opts.CoverageGaps = append(inv.opts.CoverageGaps, gap)
		}
	}
}

func (inv *Inventory) requiresHA(g *memberGroup) bool {
	return g.members[0].Cluster != "" || g.hasDeclaredRole || slices.ContainsFunc(g.members, func(entry Membership) bool {
		m := inv.byName[entry.Name]
		return entry.ObservedHA.Valid() || m != nil && (m.ha || m.evidence.HA.Valid())
	})
}

// A partially observed group or a mixed HA mode cannot establish one primary.
func (inv *Inventory) observedActive(g *memberGroup) string {
	var active string
	for _, entry := range g.members {
		role := entry.ObservedHA
		if m := inv.byName[entry.Name]; m != nil {
			role = m.evidence.HA
		}
		if !role.Valid() {
			return ""
		}
		if role.Role == firemon.HARoleActive {
			if active != "" {
				return ""
			}
			active = entry.Name
		}
	}
	return active
}
