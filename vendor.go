package firemon

import (
	"fmt"
	"strings"
)

// Vendor identifies the firewall operating system that produced a Config.
type Vendor uint8

// Supported vendors.
const (
	VendorUnset Vendor = iota
	// VendorHillstone is Hillstone StoneOS.
	VendorHillstone
	// VendorPaloAlto is Palo Alto Networks PAN-OS.
	VendorPaloAlto
	// VendorAliyunCloudFW is the Alibaba Cloud Firewall managed ACL service.
	VendorAliyunCloudFW
)

// The model keyword and transport identifier are two names for the same OS.
var vendorNames = [...]struct{ keyword, platform string }{
	VendorUnset:         {keyword: "unset"},
	VendorHillstone:     {keyword: "hillstone", platform: "hillstone"},
	VendorPaloAlto:      {keyword: "paloalto", platform: "palo_alto"},
	VendorAliyunCloudFW: {keyword: "aliyun-cloudfw"},
}

// ParseVendor accepts the vendor keyword, ignoring case.
func ParseVendor(text string) (Vendor, error) {
	switch strings.ToLower(text) {
	case "hillstone", "stoneos":
		return VendorHillstone, nil
	case "paloalto", "panos", "pan-os":
		return VendorPaloAlto, nil
	case "aliyun-cloudfw":
		return VendorAliyunCloudFW, nil
	default:
		return VendorUnset, fmt.Errorf("firemon: unknown vendor %q", text)
	}
}

// String returns the vendor keyword accepted by ParseVendor.
func (v Vendor) String() string {
	if int(v) >= len(vendorNames) {
		return "invalid"
	}
	return vendorNames[v].keyword
}

// PlatformKey returns the device transport platform for this operating system.
func (v Vendor) PlatformKey() string {
	if !v.Valid() {
		return ""
	}
	return vendorNames[v].platform
}

// Valid reports whether v is a supported vendor.
func (v Vendor) Valid() bool { return v > VendorUnset && int(v) < len(vendorNames) }

// MarshalText implements encoding.TextMarshaler.
func (v Vendor) MarshalText() ([]byte, error) {
	if !v.Valid() {
		return nil, fmt.Errorf("firemon: cannot marshal vendor %d", uint8(v))
	}
	return []byte(v.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (v *Vendor) UnmarshalText(text []byte) error {
	parsed, err := ParseVendor(string(text))
	if err != nil {
		return err
	}
	*v = parsed
	return nil
}

// AddressStage tells which form of a translated address a security rule
// matches.
type AddressStage uint8

// Address stages.
const (
	AddressStageUnset AddressStage = iota
	// AddressStageOriginal matches the address before NAT.
	AddressStageOriginal
	// AddressStageTranslated matches the address after NAT.
	AddressStageTranslated
)

// Valid reports whether s is a declared AddressStage value.
func (s AddressStage) Valid() bool { return s <= AddressStageTranslated }

// MarshalText implements encoding.TextMarshaler.
func (s AddressStage) MarshalText() ([]byte, error) { return marshalEnum(s) }

// NATOrder tells how NAT rules are ordered and applied.
type NATOrder uint8

// NAT orders.
const (
	NATOrderUnset NATOrder = iota
	// NATOrderSeparate applies destination NAT before routing and source NAT
	// after the policy, each from its own ordered list (Hillstone).
	NATOrderSeparate
	// NATOrderSingle applies the first matching rule of one list, which
	// decides both translations, matching the original packet and the
	// pre-NAT zones (PAN-OS).
	NATOrderSingle
)

// String returns the order name.
func (o NATOrder) String() string {
	switch o {
	case NATOrderUnset:
		return "unset"
	case NATOrderSeparate:
		return "separate"
	case NATOrderSingle:
		return "single"
	default:
		return "invalid"
	}
}

// Valid reports whether o is a declared NATOrder value.
func (o NATOrder) Valid() bool { return o <= NATOrderSingle }

// MarshalText implements encoding.TextMarshaler.
func (o NATOrder) MarshalText() ([]byte, error) { return marshalEnum(o) }

// UnmarshalText implements encoding.TextUnmarshaler.
func (o *NATOrder) UnmarshalText(text []byte) error {
	return unmarshalEnum(o, text, "NAT order", NATOrderUnset, NATOrderSeparate, NATOrderSingle)
}

// Semantics records the vendor behaviour policy evaluation depends on. The
// vendor parser fills it in; the query engine never switches on Vendor.
type Semantics struct {
	// PolicyDestination is the destination address form security rules
	// match when destination NAT applies. Zones are always derived from the
	// translated destination.
	PolicyDestination AddressStage `json:"policy_destination"`
	// IntrazoneAction applies to traffic that enters and leaves the same zone
	// and matches no rule.
	IntrazoneAction Action `json:"intrazone_action"`
	// InterzoneAction applies to traffic between different zones that
	// matches no rule.
	InterzoneAction Action `json:"interzone_action"`
	// IntrazoneDenyResponse and InterzoneDenyResponse retain the native
	// refusal behaviour of the default rules, as in SecurityRuleSpec.
	IntrazoneDenyResponse string `json:"intrazone_deny_response,omitempty"`
	InterzoneDenyResponse string `json:"interzone_deny_response,omitempty"`
	// DefaultVirtualRouter is the routing context used when a request does
	// not name one.
	DefaultVirtualRouter string `json:"default_virtual_router,omitempty"`
	// StaticRouteDistance is the administrative distance of a static route
	// when the configuration omits it.
	StaticRouteDistance uint32 `json:"static_route_distance,omitempty"`
	// NATOrder selects how NAT rules apply; unset behaves as separate.
	NATOrder NATOrder `json:"nat_order,omitempty"`
	// StaticNATFirst checks both directions of each static mapping before
	// dynamic NAT. A match bypasses both regular NAT tables (StoneOS BNAT).
	StaticNATFirst bool `json:"static_nat_first,omitempty"`
	// PortServicesOnly reports that service objects carry only TCP, UDP or
	// SCTP ports; other protocols need application matching (PAN-OS).
	PortServicesOnly bool `json:"port_services_only,omitempty"`
	// IPv4InIPv6Selectors also matches IPv4 packets against their zero-extended
	// addresses in IPv6 policy selectors. Routes and translation pools keep their family.
	IPv4InIPv6Selectors bool `json:"ipv4_in_ipv6_selectors,omitempty"`
	// DeviceResolvedFQDN matches FQDN objects by the device DNS cache.
	DeviceResolvedFQDN bool `json:"device_resolved_fqdn,omitempty"`
	// KnownUser and UnknownUser name the policy selectors for the presence
	// or absence of an IP-to-user mapping. Empty values mean literal names only.
	KnownUser   string `json:"known_user,omitempty"`
	UnknownUser string `json:"unknown_user,omitempty"`
	// NumericRuleIDs reports that rule IDs are device-assigned numbers
	// (Hillstone) rather than rule names (PAN-OS).
	NumericRuleIDs bool `json:"numeric_rule_ids,omitempty"`
}
