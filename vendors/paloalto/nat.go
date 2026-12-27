package paloalto

import (
	"slices"
	"strings"

	"github.com/gatework/firemon"
)

// buildNATRules materializes the NAT rule drafts. A static-ip translation
// marked bi-directional becomes a static NAT; every other rule becomes an
// ordered dynamic NAT, one per translated side.
func (s *state) buildNATRules() {
	for i, d := range s.nat.drafts {
		n := firemon.NATRuleSpec{ID: d.name, Name: d.name, Precedence: i + 1}
		var bidirectional bool
		for _, attr := range d.attrs {
			if !s.natAttribute(&n, attr, &bidirectional) {
				s.natGap(d, &n, "invalid NAT attribute", attr...)
			}
		}
		src, dst := n.TranslatedSource, n.TranslatedDestination
		if dst.Port != 0 && dst.Mode != firemon.TranslationModeAddress || src.StaticIP && src.Mode == firemon.TranslationModeUnset {
			s.natGap(d, &n, "incomplete NAT translation")
		}
		if bidirectional && (len(n.Source) != 1 || len(src.Addresses) != 1) {
			s.natGap(d, &n, "bi-directional static NAT with several or any sources: the reverse mapping is not modelled")
		}
		s.emitNAT(n, bidirectional)
	}
}

func (s *state) natGap(d draft, n *firemon.NATRuleSpec, reason string, attr ...string) {
	n.Conditions = append(n.Conditions, firemon.Criterion(firemon.ConditionOther, reason, attr...))
	s.cfg.Diagnostics = append(s.cfg.Diagnostics, firemon.Diagnostic{
		Line: d.line, Text: "nat rule " + d.name, Reason: reason, Impact: firemon.DiagnosticForwarding,
	})
}

func (s *state) natAttribute(n *firemon.NATRuleSpec, attr []string, bidirectional *bool) bool {
	if len(attr) == 0 || n.ID == "" {
		return false
	}
	key, values := attr[0], attr[1:]
	switch key {
	case "description":
		n.Description = strings.Join(values, " ")
		return true
	case "tag":
		n.Tags = addTags(n.Tags, values)
		return true
	case "group-tag":
		n.Group = strings.Join(values, " ")
		return true
	case "uuid":
		return true
	}
	if len(values) == 0 || slices.Contains(values, "") {
		return false
	}
	switch key {
	case "from":
		n.From = append(n.From, anyless(values)...)
	case "to":
		n.To = append(n.To, anyless(values)...)
	case "source":
		n.Source = append(n.Source, s.operands(values)...)
	case "destination":
		n.Destination = append(n.Destination, s.operands(values)...)
	case "service":
		n.Services = append(n.Services, anyless(values)...)
	case "to-interface":
		if v := strings.Join(values, " "); v != "any" {
			n.Egress = v
		}
	case "disabled":
		if !validSwitch(values) {
			return false
		}
		n.Disabled = yes(values)
	case "nat-type":
		if t := strings.Join(values, " "); t != "ipv4" {
			n.Conditions = append(n.Conditions, firemon.Criterion(firemon.ConditionOther, "nat-type "+t))
		}
	case "source-translation":
		if slices.Contains(values, "fallback") || slices.Contains(values, "floating-ip") {
			n.Conditions = append(n.Conditions, firemon.Criterion(firemon.ConditionOther, "source-translation "+strings.Join(values, " ")))
		}
		return s.sourceTranslation(&n.TranslatedSource, values, bidirectional)
	case "destination-translation", "dynamic-destination-translation":
		n.TranslatedDestination.StaticIP = key == "destination-translation"
		return s.destinationTranslation(&n.TranslatedDestination, values)
	default:
		return false
	}
	return true
}

// emitNAT records one PAN-OS NAT rule. The rulebase is a single
// first-match list, so the rule keeps both translations; a rule without
// translation exempts traffic. A bi-directional static-ip rule also adds
// its reverse half as an inbound-only static mapping at the same precedence.
func (s *state) emitNAT(n firemon.NATRuleSpec, bidirectional bool) {
	// An unread translation cannot establish an exemption or a reverse mapping.
	if len(n.Conditions) == 0 && n.TranslatedSource.Mode == firemon.TranslationModeUnset && n.TranslatedDestination.Mode == firemon.TranslationModeUnset {
		n.TranslatedSource.Mode, n.TranslatedDestination.Mode = firemon.TranslationModeNone, firemon.TranslationModeNone
	}
	s.cfg.NATRules = append(s.cfg.NATRules, n)
	src := n.TranslatedSource
	if bidirectional && len(n.Conditions) == 0 && len(n.Source) == 1 && len(src.Addresses) == 1 {
		s.cfg.StaticMappings = append(s.cfg.StaticMappings, firemon.StaticMappingSpec{
			ID: n.ID, Name: n.Name, Real: n.Source[0], Mapped: src.Addresses[0], Zones: slices.Clone(n.To),
			Disabled: n.Disabled, Precedence: n.Precedence, InboundOnly: true,
		})
	}
}

// sourceTranslation parses one source-translation statement and records
// the optional reverse mapping on a static rule. It reports valid syntax.
//
//	dynamic-ip-and-port interface-address interface IF [ip A]
//	dynamic-ip-and-port translated-address [ ADDRS ]
//	dynamic-ip translated-address [ ADDRS ]
//	static-ip translated-address A [bi-directional yes|no]
func (s *state) sourceTranslation(t *firemon.Translation, values []string, bidirectional *bool) bool {
	if len(values) < 3 {
		return false
	}
	mode, key, args := values[0], values[1], values[2:]
	if mode != "static-ip" && mode != "dynamic-ip" && mode != "dynamic-ip-and-port" {
		return false
	}
	t.PortTranslation = mode == "dynamic-ip-and-port"
	t.StaticIP = mode == "static-ip"
	switch key {
	case "interface-address":
		return t.PortTranslation && s.interfaceTranslation(t, args)
	case "translated-address":
		if t.StaticIP && len(args) == 3 && args[1] == "bi-directional" && validSwitch(args[2:]) {
			*bidirectional = yes(args[2:])
			args = args[:1]
		}
		if t.StaticIP && len(args) != 1 {
			return false
		}
		t.Mode = firemon.TranslationModeAddress
		t.Addresses = append(t.Addresses, s.operands(args)...)
		return len(t.Addresses) != 0
	case "bi-directional":
		if !t.StaticIP || !validSwitch(args) {
			return false
		}
		*bidirectional = yes(args)
	default:
		return false
	}
	return true
}

// interfaceTranslation accepts the interface and its host on one line or
// in separate statements, in either statement order.
func (s *state) interfaceTranslation(t *firemon.Translation, args []string) bool {
	if len(args) >= 2 && args[0] == "interface" {
		t.Interface = args[1]
		if t.Mode != firemon.TranslationModeAddress {
			t.Mode = firemon.TranslationModeInterface
		}
		args = args[2:]
		if len(args) == 0 {
			return true
		}
	}
	if len(args) != 2 || args[0] != "ip" {
		return false
	}
	t.Mode = firemon.TranslationModeAddress
	if _, named := s.hostBits[args[1]]; named {
		t.InterfaceAddressObject = args[1]
	}
	t.Addresses = s.operands(s.hostAddresses(args[1:]))
	return len(t.Addresses) != 0
}

// destinationTranslation parses translated-address A | translated-port N.
func (s *state) destinationTranslation(t *firemon.Translation, values []string) bool {
	if len(values) < 2 {
		return false
	}
	switch values[0] {
	case "translated-address":
		t.Mode = firemon.TranslationModeAddress
		t.Addresses = s.operands(values[1:])
		return len(t.Addresses) != 0
	case "translated-port":
		p, err := parseUint32(values[1])
		if len(values) != 2 || err != nil || p == 0 || p > 0xffff {
			return false
		}
		t.Port = uint16(p)
		return true
	default:
		return false
	}
}
