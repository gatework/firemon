package design

import (
	"fmt"
	"net/netip"
)

// NATMode is the translation an intent asks for.
type NATMode uint8

// NAT modes.
const (
	NATModeUnset NATMode = iota
	// NATModeSource translates the intent's sources on the way out
	// (SNAT, PAT): to Address, or to the egress interface address.
	NATModeSource
	// NATModeDestination publishes the intent's destination, one server,
	// at Address and Port (DNAT, port forwarding).
	NATModeDestination
	// NATModeStatic maps Address one to one to the intent's destination,
	// in both directions.
	NATModeStatic
)

// String returns the mode name.
func (m NATMode) String() string {
	switch m {
	case NATModeUnset:
		return "unset"
	case NATModeSource:
		return "source"
	case NATModeDestination:
		return "destination"
	case NATModeStatic:
		return "static"
	default:
		return "invalid"
	}
}

// MarshalText implements encoding.TextMarshaler.
func (m NATMode) MarshalText() ([]byte, error) { return []byte(m.String()), nil }

// UnmarshalText restores the translation mode of a reviewed intent.
func (m *NATMode) UnmarshalText(b []byte) error {
	for _, mode := range []NATMode{NATModeUnset, NATModeSource, NATModeDestination, NATModeStatic} {
		if string(b) == mode.String() {
			*m = mode
			return nil
		}
	}
	return fmt.Errorf("design: unsupported NAT mode %q", b)
}

// NATIntent asks for a translation with the access. The intent's
// addresses are the real ones: the private sources of source NAT, the
// private server of destination and static NAT.
type NATIntent struct {
	Mode NATMode `json:"mode"`
	// Address is the public address: the translated source, or the
	// published destination. Zero reuses the address of an existing rule
	// on the same egress, or for source NAT the egress interface address.
	Address netip.Addr `json:"address,omitzero"`
	// Port is the published port of destination NAT; zero publishes the
	// intent's service unchanged.
	Port uint16 `json:"port,omitempty"`
	// Interface is the egress of source NAT; empty takes it from routing.
	Interface string `json:"interface,omitempty"`
}

// NATStatus is the outcome of the NAT part of a plan.
type NATStatus uint8

// NAT statuses.
const (
	NATStatusUnset NATStatus = iota
	// NATStatusSatisfied: the rules that match first already translate as
	// asked; nothing is added.
	NATStatusSatisfied
	// NATStatusAdded: a new rule is placed where it matches first.
	NATStatusAdded
	// NATStatusNeedsAddress: a missing or ambiguous public address; assign
	// the intended address and plan again.
	NATStatusNeedsAddress
	// NATStatusIndeterminate: NAT rules that cannot be evaluated, or a
	// request the planner cannot translate safely.
	NATStatusIndeterminate
	// NATStatusConflict: an existing rule that matches first already
	// publishes the address and port elsewhere; OverrideNAT places the new
	// rule in front of it.
	NATStatusConflict
)

// String returns the status name.
func (s NATStatus) String() string {
	switch s {
	case NATStatusUnset:
		return "unset"
	case NATStatusSatisfied:
		return "satisfied"
	case NATStatusAdded:
		return "added"
	case NATStatusNeedsAddress:
		return "needs-address"
	case NATStatusIndeterminate:
		return "indeterminate"
	case NATStatusConflict:
		return "conflict"
	default:
		return "invalid"
	}
}

// MarshalText implements encoding.TextMarshaler.
func (s NATStatus) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText decodes the status of an assessed translation.
func (s *NATStatus) UnmarshalText(text []byte) error {
	for status := NATStatusUnset; status <= NATStatusConflict; status++ {
		if string(text) == status.String() {
			*s = status
			return nil
		}
	}
	return fmt.Errorf("design: unknown NAT status %q", text)
}

// NATOutcome reports the NAT part of a plan.
type NATOutcome struct {
	Status NATStatus `json:"status"`
	// Existing lists the rules that already translate the intent.
	Existing []string `json:"existing,omitempty"`
	// Rule is the new rule; Before the rule it is placed in front of, so
	// that it matches first.
	Rule   string `json:"rule,omitempty"`
	Before string `json:"before,omitempty"`
	// Address is the public address used; Interface is set instead when
	// sources take the egress interface address.
	Address   string `json:"address,omitempty"`
	Interface string `json:"interface,omitempty"`
	// Reused reports an address taken from an existing NAT rule.
	Reused bool   `json:"reused,omitempty"`
	Reason string `json:"reason,omitempty"`
}
