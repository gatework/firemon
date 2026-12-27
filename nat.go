package firemon

import "cmp"

// NATKind tells which address a dynamic NAT rule rewrites.
type NATKind uint8

// NAT kinds.
const (
	NATKindUnset NATKind = iota
	// NATKindSource rewrites the source address (SNAT).
	NATKindSource
	// NATKindDestination rewrites the destination address (DNAT).
	NATKindDestination
)

// String returns "source", "destination" or "unset".
func (k NATKind) String() string {
	switch k {
	case NATKindUnset:
		return "unset"
	case NATKindSource:
		return "source"
	case NATKindDestination:
		return "destination"
	default:
		return "invalid"
	}
}

// Valid reports whether k is a declared NATKind value.
func (k NATKind) Valid() bool { return k <= NATKindDestination }

// MarshalText implements encoding.TextMarshaler.
func (k NATKind) MarshalText() ([]byte, error) { return marshalEnum(k) }

// TranslationMode tells how a NAT rule chooses the translated address.
type TranslationMode uint8

// Translation modes.
const (
	TranslationModeUnset TranslationMode = iota
	// TranslationModeNone leaves the address unchanged (no-NAT exemption).
	TranslationModeNone
	// TranslationModeAddress translates to the addresses in Translation.Addresses.
	TranslationModeAddress
	// TranslationModeInterface translates to the egress interface address.
	TranslationModeInterface
)

// String returns the mode name.
func (m TranslationMode) String() string {
	switch m {
	case TranslationModeUnset:
		return "unset"
	case TranslationModeNone:
		return "none"
	case TranslationModeAddress:
		return "address"
	case TranslationModeInterface:
		return "interface"
	default:
		return "invalid"
	}
}

// Valid reports whether m is a declared TranslationMode value.
func (m TranslationMode) Valid() bool { return m <= TranslationModeInterface }

// MarshalText implements encoding.TextMarshaler.
func (m TranslationMode) MarshalText() ([]byte, error) { return marshalEnum(m) }

// Translation describes the rewritten side of a NAT rule.
type Translation struct {
	Mode      TranslationMode `json:"mode"`
	Addresses []AddressRef    `json:"addresses,omitempty"`
	Interface string          `json:"interface,omitempty"`
	// InterfaceAddressObject is the native object supplying the interface
	// host address. Addresses retains the host even if the object has a mask.
	InterfaceAddressObject string `json:"interface_address_object,omitempty"`
	// Port is the translated destination port; zero keeps the original.
	Port uint16 `json:"port,omitempty"`
	// PortTranslation reports source port rewriting (PAT, dynamic-ip-and-port).
	PortTranslation bool `json:"port_translation,omitempty"`
	// StaticIP selects a fixed one-to-one translation instead of pool allocation.
	StaticIP bool `json:"static_ip,omitempty"`
}

// NATRuleSpec is an ordered NAT rule (Hillstone snatrule and dnatrule,
// PAN-OS NAT rulebase). It may translate the source, the destination or
// both; a rule whose translations are TranslationModeNone exempts traffic
// from later NAT rules. Empty lists mean "any".
type NATRuleSpec struct {
	Tags          []string     `json:"tags,omitempty"`
	Group         string       `json:"group,omitempty"`
	ID            string       `json:"id"`
	Name          string       `json:"name,omitempty"`
	Description   string       `json:"description,omitempty"`
	VirtualRouter string       `json:"virtual_router,omitempty"`
	From          []string     `json:"from,omitempty"`
	To            []string     `json:"to,omitempty"`
	Egress        string       `json:"egress,omitempty"`
	Source        []AddressRef `json:"source,omitempty"`
	Destination   []AddressRef `json:"destination,omitempty"`
	Services      []string     `json:"services,omitempty"`
	// TranslatedSource and TranslatedDestination describe the rewritten
	// sides; TranslationModeUnset leaves that side to other rules.
	TranslatedSource      Translation `json:"translated_source,omitzero"`
	TranslatedDestination Translation `json:"translated_destination,omitzero"`
	Disabled              bool        `json:"disabled,omitempty"`
	// Precedence orders the rule among all NAT entries, static mappings
	// included, on vendors with one NAT rulebase (Semantics.NATOrder).
	Precedence int `json:"precedence,omitempty"`
	// Conditions are criteria beyond addresses and services, such as an
	// ingress interface or a translation the model does not hold; the rule
	// is then undecidable.
	Conditions []Condition `json:"conditions,omitempty"`
}

// TableSide identifies the physical table on platforms with separate NAT lists.
func (n NATRuleSpec) TableSide() NATKind {
	if n.TranslatedDestination.Mode != TranslationModeUnset {
		return NATKindDestination
	}
	return NATKindSource
}

// NATTableRouter returns the owner of a NAT table. A shared rulebase has no router owner.
func (s Semantics) NATTableRouter(vr string) string {
	if s.NATOrder == NATOrderSingle {
		return ""
	}
	return cmp.Or(vr, s.DefaultVirtualRouter)
}

// SameNATTable reports whether two rules share a physical insertion order and ID namespace.
func (s Semantics) SameNATTable(a, b NATRuleSpec) bool {
	return s.NATOrder == NATOrderSingle || a.TableSide() == b.TableSide() &&
		s.NATTableRouter(a.VirtualRouter) == s.NATTableRouter(b.VirtualRouter)
}

// StaticMappingSpec is a one-to-one bidirectional mapping between real (internal)
// and mapped (public) addresses (Hillstone bnatrule, PAN-OS static-ip
// bi-directional). Both sides must hold the same number of addresses.
// Outbound traffic from Real gets the Mapped source; inbound traffic to
// Mapped gets the Real destination.
type StaticMappingSpec struct {
	ID            string     `json:"id"`
	Name          string     `json:"name,omitempty"`
	VirtualRouter string     `json:"virtual_router,omitempty"`
	Real          AddressRef `json:"real"`
	Mapped        AddressRef `json:"mapped"`
	// From restricts the zones outbound traffic comes from; empty means any.
	From []string `json:"from,omitempty"`
	// Zones restricts where the mapped address is visible: the egress zone
	// of outbound traffic and the ingress zone of inbound traffic.
	Zones      []string `json:"zones,omitempty"`
	Disabled   bool     `json:"disabled,omitempty"`
	Precedence int      `json:"precedence,omitempty"`
	// InboundOnly marks the reverse half of a rule whose outbound half is a
	// NATRuleSpec (PAN-OS bi-directional static-ip).
	InboundOnly bool `json:"inbound_only,omitempty"`
}
