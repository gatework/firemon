package migrate

// ItemKind classifies a translated item.
type ItemKind uint8

// Item kinds.
const (
	ItemKindUnset ItemKind = iota
	ItemKindVirtualRouter
	ItemKindZone
	ItemKindInterface
	ItemKindRoute
	ItemKindSchedule
	ItemKindAddress
	ItemKindAddressGroup
	ItemKindService
	ItemKindServiceGroup
	ItemKindRule
	ItemKindNAT
	// ItemKindDefault is a default action made explicit.
	ItemKindDefault
	ItemKindPolicyRoute
	ItemKindPolicyBinding
	// ItemKindExternal is a source construct referenced by the parser but
	// outside the configuration the target can reproduce.
	ItemKindExternal
)

// String returns the kind name.
func (k ItemKind) String() string {
	switch k {
	case ItemKindUnset:
		return "unset"
	case ItemKindVirtualRouter:
		return "virtual-router"
	case ItemKindZone:
		return "zone"
	case ItemKindInterface:
		return "interface"
	case ItemKindRoute:
		return "route"
	case ItemKindSchedule:
		return "schedule"
	case ItemKindAddress:
		return "address"
	case ItemKindAddressGroup:
		return "address-group"
	case ItemKindService:
		return "service"
	case ItemKindServiceGroup:
		return "service-group"
	case ItemKindRule:
		return "rule"
	case ItemKindNAT:
		return "nat"
	case ItemKindPolicyRoute:
		return "policy-route"
	case ItemKindPolicyBinding:
		return "policy-binding"
	case ItemKindExternal:
		return "external"
	case ItemKindDefault:
		return "default"
	default:
		return "invalid"
	}
}

// MarshalText implements encoding.TextMarshaler.
func (k ItemKind) MarshalText() ([]byte, error) { return []byte(k.String()), nil }

// Item is the translation of one source item.
type Item struct {
	Kind     ItemKind `json:"kind"`
	Source   string   `json:"source"`
	Target   []string `json:"target,omitempty"`
	Fidelity Fidelity `json:"fidelity"`
	Reason   string   `json:"reason,omitempty"`
}
