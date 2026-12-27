package design

import (
	"strconv"
	"strings"

	"github.com/gatework/firemon/traffic"
	"github.com/gatework/netops/v2/set/ipset"
)

// Naming names the objects and rules a plan creates. Nil functions fall
// back to DefaultNaming.
type Naming struct {
	// Address names an object holding one address range.
	Address func(r ipset.Range) string
	// Service names an object holding one service rectangle.
	Service func(r traffic.ServiceRange) string
	// Rule names a new rule; index counts the rules created for one intent.
	Rule func(i Intent, index int) string
	// Sanitize adapts a name to the vendor's object name rules.
	Sanitize func(name string) string
	// Group names a group that aggregates the objects of one field of a new
	// or extended rule.
	Group func(rule string, field Field) string
}

// DefaultNaming follows the operations convention of the Perl designer:
// Host_10.0.0.1, Net_10.0.0.0_24, Range_10.0.0.1-10.0.0.9, TCP_80,
// TCP_8000-8010, UDP_53, ICMP, ICMP_8, PROTO_89; rules are named after the
// intent name or fm_<index>.
func DefaultNaming() Naming {
	return Naming{Address: addressName, Service: serviceName, Rule: ruleName, Sanitize: func(s string) string { return s }, Group: groupName}
}

func (n Naming) withDefaults() Naming {
	d := DefaultNaming()
	if n.Address == nil {
		n.Address = d.Address
	}
	if n.Service == nil {
		n.Service = d.Service
	}
	if n.Rule == nil {
		n.Rule = d.Rule
	}
	if n.Sanitize == nil {
		n.Sanitize = d.Sanitize
	}
	if n.Group == nil {
		n.Group = d.Group
	}
	return n
}

func addressName(r ipset.Range) string {
	if r.From() == r.To() {
		return "Host_" + r.From().String()
	}
	if p, ok := r.Prefix(); ok {
		return "Net_" + p.Addr().String() + "_" + strconv.Itoa(p.Bits())
	}
	return "Range_" + r.From().String() + "-" + r.To().String()
}

func serviceName(r traffic.ServiceRange) string {
	if r.IsAnyProtocol() {
		return "ANY"
	}
	p := r.ProtocolLow
	var b strings.Builder
	switch {
	case p.HasPorts():
		b.WriteString(strings.ToUpper(p.String()) + "_" + strings.ReplaceAll(r.Dst.String(), "any", "ALL"))
		if !r.Src.IsAny() {
			b.WriteString("_FROM_" + r.Src.String())
		}
	case p.IsICMP():
		b.WriteString(strings.ToUpper(p.String()))
		if !r.Dst.IsAny() {
			b.WriteString("_" + strconv.Itoa(int(r.Dst.Low>>8)))
		}
	default:
		b.WriteString("PROTO_" + p.String())
	}
	if r.ProtocolHigh != r.ProtocolLow {
		b.WriteString("_TO_" + r.ProtocolHigh.String())
	}
	return b.String()
}

func ruleName(i Intent, index int) string {
	base := i.Name
	if base == "" {
		base = "fm"
	}
	if index == 0 && i.Name != "" {
		return base
	}
	return base + "_" + strconv.Itoa(index+1)
}

// groupName names an aggregating group after its rule: req_src, req_dst,
// req_svc.
func groupName(rule string, field Field) string {
	switch field {
	case FieldSource:
		return rule + "_src"
	case FieldDestination:
		return rule + "_dst"
	case FieldService:
		return rule + "_svc"
	case FieldUnset:
	}
	return rule + "_grp"
}
