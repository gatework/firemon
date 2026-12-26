package query

import (
	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// NATRole is how an address takes part in a NAT rule.
type NATRole uint8

// NAT roles.
const (
	NATRoleUnset NATRole = iota
	// NATRoleOutbound: the address is a source the rule translates when it
	// goes out.
	NATRoleOutbound
	// NATRolePublished: the address is an internal server the rule
	// publishes at a public address.
	NATRolePublished
	// NATRoleInbound: the address is public; the rule translates it to an
	// internal one.
	NATRoleInbound
	// NATRolePool: the address is one sources are translated to.
	NATRolePool
	// NATRoleExempt: the rule matches the address and translates nothing.
	NATRoleExempt
)

// String returns the role name used in JSON output.
func (r NATRole) String() string {
	switch r {
	case NATRoleUnset:
		return "unset"
	case NATRoleOutbound:
		return "outbound"
	case NATRolePublished:
		return "published"
	case NATRoleInbound:
		return "inbound"
	case NATRolePool:
		return "pool"
	case NATRoleExempt:
		return "exempt"
	default:
		return "invalid"
	}
}

// MarshalText implements encoding.TextMarshaler.
func (r NATRole) MarshalText() ([]byte, error) { return []byte(r.String()), nil }

// NATState describes a NAT entry for the address and service looked up.
type NATState uint8

// NAT states.
const (
	NATStateUnset NATState = iota
	// NATStateActive: the entry translated the evaluated traffic.
	NATStateActive
	// NATStateShadowed: an earlier rule of the same list matches all of
	// the entry's traffic first.
	NATStateShadowed
	// NATStateDisabled: the entry is disabled.
	NATStateDisabled
	// NATStatePossible: the entry cannot be evaluated exactly offline.
	NATStatePossible
	// NATStatePartiallyShadowed: both this entry and earlier entries translate parts of the request.
	NATStatePartiallyShadowed
)

// String returns the state name used in JSON output.
func (s NATState) String() string {
	switch s {
	case NATStateUnset:
		return "unset"
	case NATStateActive:
		return "active"
	case NATStateShadowed:
		return "shadowed"
	case NATStateDisabled:
		return "disabled"
	case NATStatePossible:
		return "possible"
	case NATStatePartiallyShadowed:
		return "partially-shadowed"
	default:
		return "invalid"
	}
}

// MarshalText implements encoding.TextMarshaler.
func (s NATState) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// NATUse is one NAT entry an address takes part in.
type NATUse struct {
	Rule   *firemon.NATRule       `json:"-"`
	Static *firemon.StaticMapping `json:"-"`
	RuleID string                 `json:"rule_id"`
	Role   NATRole                `json:"role"`
	Side   firemon.NATKind        `json:"side"`
	// The rule's configured routing and zone constraints. For a static entry,
	// From is its internal source zone list and MappedZones its public side.
	VirtualRouter   string   `json:"virtual_router,omitempty"`
	EgressInterface string   `json:"egress_interface,omitempty"`
	From            []string `json:"from_zones,omitempty"`
	To              []string `json:"to_zones,omitempty"`
	MappedZones     []string `json:"mapped_zones,omitempty"`
	// Mode identifies the dynamic translation even when its pool cannot be resolved.
	FixedAddress        bool                    `json:"fixed_address,omitempty"`
	PortTranslation     bool                    `json:"port_translation,omitempty"`
	Bidirectional       bool                    `json:"bidirectional,omitempty"`
	RewritesSource      bool                    `json:"rewrites_source,omitempty"`
	RewritesDestination bool                    `json:"rewrites_destination,omitempty"`
	Mode                firemon.TranslationMode `json:"translation_mode,omitzero"`
	// Match is what the entry matches before translation: the public
	// address and port of a destination translation, the sources of a
	// source translation.
	Match traffic.Space `json:"match"`
	// Translated is what the translated side becomes; Interface names the
	// egress interface whose address source NAT uses when there is no
	// fixed address.
	Translated traffic.AddressSet `json:"translated"`
	Interface  string             `json:"interface,omitempty"`
	// FirstMatches contains only traffic actually decided by this entry on a
	// resolved path. Match and Query above describe the broader rule selectors.
	FirstMatches []NATMatch `json:"first_matches,omitempty"`
	// Service is the destination service after translation (the internal
	// port of a published server).
	Service traffic.ServiceSet `json:"service"`
	// RuleNumber is the one-based position in the physical NAT table.
	RuleNumber int      `json:"rule_number,omitempty"`
	State      NATState `json:"state"`
	ShadowedBy string   `json:"shadowed_by,omitempty"`
	// Shadowing disambiguates equal identifiers in separate physical NAT tables.
	Shadowing []NATRef `json:"shadowing,omitempty"`
	// Query is the matching pre-NAT traffic. QueryServiceAfter is the same service
	// in the translated tuple, including its original source-port restriction.
	Query             traffic.Space      `json:"query"`
	ConfirmedMatch    bool               `json:"confirmed_match,omitempty"`
	QueryServiceAfter traffic.ServiceSet `json:"query_service_after"`
	SourceLines       []string           `json:"rule_configuration,omitempty"`
	ObjectLines       []string           `json:"referenced_objects,omitempty"`
	Review            []string           `json:"review,omitempty"`
	// LookupSide distinguishes the two address operands of a NAT exemption.
	LookupSide firemon.NATKind `json:"exempt_lookup_side,omitzero"`
}

// ForMatch narrows a configuration entry to one path proven by the first-match evaluator.
func (u NATUse) ForMatch(match NATMatch) NATUse {
	u.State, u.ConfirmedMatch = NATStateActive, true
	u.Query, u.Translated, u.QueryServiceAfter = match.Before, match.Address, match.ServiceAfter
	u.FirstMatches = []NATMatch{match}
	u.ShadowedBy, u.Review, u.Shadowing = "", nil, nil
	return u
}

// NATMatch pairs the original packet scope with its translation on one exit.
// A dynamic pool retains all eligible addresses. A static mapping preserves
// the offset of the matched hosts. Exemptions leave Address empty.
type NATMatch struct {
	Before       traffic.Space      `json:"before"`
	After        traffic.Space      `json:"after"`
	Address      traffic.AddressSet `json:"address"`
	ServiceAfter traffic.ServiceSet `json:"service_after"`
	// SourcePortDynamic indicates source PAT on this path. A transport
	// source port in After is allocated by the device for each session.
	SourcePortDynamic bool   `json:"source_port_dynamic,omitempty"`
	EgressInterface   string `json:"egress_interface,omitempty"`
	EgressZone        string `json:"egress_zone,omitempty"`
	PolicyRouteID     string `json:"policy_route_id,omitempty"`
}
