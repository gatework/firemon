package paloalto

import (
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/firemon"
)

// pbfPolicyID is the entry ID of a PBF rule: every PBF rule is its own
// policy, bound to its own source zones or interfaces, and the rules keep
// their order across policies.
const pbfPolicyID = "pbf"

// buildPBF materializes policy-based forwarding rules:
//
//	rulebase pbf rules NAME from zone [ Z ] | from interface [ IF ]
//	  source | destination | service | source-user | application
//	  negate-source | negate-destination yes
//	  action forward egress-interface IF | action forward nexthop ip-address A
//	  enforce-symmetric-return ... | disabled yes | description D
func (s *state) buildPBF() {
	for _, d := range s.pbf.drafts {
		r := firemon.PolicyRoute{Policy: d.name, ID: pbfPolicyID}
		before := len(s.cfg.PolicyBindings)
		action := ""
		malformed := false
		for _, attr := range d.attrs {
			if malformedSecurityAttribute(attr) {
				malformed = true
				continue
			}
			key, values := attr[0], attr[1:]
			switch key {
			case "from":
				if !s.pbfFrom(d.name, values) {
					malformed = true
				}
			case "source":
				r.Source = append(r.Source, s.operands(values)...)
			case "destination":
				r.Destination = append(r.Destination, s.operands(values)...)
			case "service":
				r.Services = append(r.Services, anyless(values)...)
			case "source-user", "application":
				if vs := anyless(values); len(vs) > 0 {
					r.Conditions = append(r.Conditions, firemon.Criterion(criterionKind(key), key+" "+strings.Join(vs, ","), vs...))
				}
			case "negate-source":
				r.NegateSource = yes(values)
			case "negate-destination":
				r.NegateDestination = yes(values)
			case "action":
				if action != "" && action != values[0] || !validPBFAction(values) {
					malformed = true
					continue
				}
				action = values[0]
				s.pbfAction(&r, values)
			case "disabled":
				r.Disabled = yes(values)
			case "enforce-symmetric-return":
				s.pbfReturn(&r, values, d.line)
			case "schedule":
				s.pbfSchedule(&r, values)
			case "description", "tag", "group-tag":
				// Metadata only.
			default:
				r.Conditions = append(r.Conditions, firemon.Criterion(firemon.ConditionOther, strings.Join(attr, " ")))
			}
		}
		r.VirtualRouter = s.ifaceVR[r.Interface]
		if action == "forward" && !s.validPBFExit(&r, s.cfg.PolicyBindings[before:]) {
			malformed = true
		}
		if !r.Disabled && (malformed || action == "" || len(s.cfg.PolicyBindings) == before) {
			s.cfg.Diagnostics = append(s.cfg.Diagnostics, firemon.Diagnostic{Line: d.line, Text: d.name, Reason: "invalid policy forwarding rule", Impact: firemon.DiagnosticForwarding})
		}
		s.cfg.PolicyRoutes = append(s.cfg.PolicyRoutes, r)
	}
}

// validPBFExit checks that the selected port is a data-plane interface
// reachable in the ingress routing context. An unknown exit cannot simply
// skip this policy and let a later rule decide the packet.
func (s *state) validPBFExit(r *firemon.PolicyRoute, bindings []firemon.PolicyBinding) bool {
	if r.Interface == "" {
		return r.NextHop.IsValid()
	}
	idx, ok := s.ifaces[r.Interface]
	if !ok {
		return false
	}
	out := s.cfg.Interfaces[idx]
	z, ok := s.zones[out.Zone]
	if !ok || out.Management || s.cfg.Zones[z].Mode == firemon.ZoneModeTap {
		return false
	}
	for _, b := range bindings {
		var vr string
		if i, ok := s.zones[b.Zone]; ok {
			vr = s.cfg.Zones[i].VirtualRouter
		} else if i, ok := s.ifaces[b.Interface]; ok {
			vr = s.cfg.Interfaces[i].VirtualRouter
		}
		if vr != "" && r.VirtualRouter != "" && vr != r.VirtualRouter {
			return false
		}
	}
	return true
}

func (s *state) pbfSchedule(r *firemon.PolicyRoute, values []string) {
	for _, v := range anyless(values) {
		r.Conditions = append(r.Conditions, firemon.Criterion(firemon.ConditionOther, "schedule "+v))
		s.cfg.ExternalUses = append(s.cfg.ExternalUses, firemon.ExternalUse{Site: firemon.UseSitePolicyRoute, ID: "pbf " + r.Policy, Kind: firemon.ObjectKindSchedule, Name: v})
	}
}

func (s *state) pbfReturn(r *firemon.PolicyRoute, values []string, line int) {
	if len(values) < 2 {
		return
	}
	switch values[0] {
	case "enabled":
		r.SymmetricReturn = yes(values[1:])
	case "nexthop-address-list":
		for _, v := range values[1:] {
			ip, err := netip.ParseAddr(v)
			if err != nil {
				s.cfg.Diagnostics = append(s.cfg.Diagnostics, firemon.Diagnostic{Line: line, Text: v, Reason: "invalid symmetric return next hop"})
				continue
			}
			r.ReturnNextHops = append(r.ReturnNextHops, ip)
		}
	}
}

// pbfFrom binds the rule to its source zones or interfaces and reports
// whether the backup accounts for all those ingress points.
func (s *state) pbfFrom(policy string, values []string) bool {
	if len(values) < 2 || (values[0] != "zone" && values[0] != "interface") {
		return false
	}
	kind := values[0]
	entries := anyless(values[1:])
	if len(entries) == 0 {
		// A wildcard ingress applies to every data-plane zone.
		for _, z := range s.cfg.Zones {
			s.cfg.PolicyBindings = append(s.cfg.PolicyBindings, firemon.PolicyBinding{Policy: policy, Zone: z.Name})
		}
		return len(s.cfg.Zones) > 0
	}
	known := s.ifaces
	if kind == "zone" {
		known = s.zones
	}
	valid := true
	for _, v := range entries {
		if _, ok := known[v]; !ok {
			valid = false
		}
		b := firemon.PolicyBinding{Policy: policy}
		if kind == "zone" {
			b.Zone = v
		} else {
			b.Interface = v
		}
		s.cfg.PolicyBindings = append(s.cfg.PolicyBindings, b)
	}
	return valid
}

func validPBFAction(v []string) bool {
	switch v[0] {
	case "discard", "no-pbf":
		return len(v) == 1
	case "forward":
		if len(v) < 3 {
			return false
		}
		switch v[1] {
		case "egress-interface":
			return len(v) == 3
		case "monitor":
			return true
		case "nexthop":
			if v[2] == "none" {
				return len(v) == 3
			}
			if len(v) == 4 && v[2] == "ip-address" {
				ip, err := netip.ParseAddr(v[3])
				return err == nil && ip.Zone() == ""
			}
		}
	}
	return false
}

// pbfAction reads "forward egress-interface IF", "forward nexthop
// ip-address A", monitor settings and terminal discard or no-pbf actions.
func (s *state) pbfAction(r *firemon.PolicyRoute, values []string) {
	if len(values) == 1 {
		switch values[0] {
		case "discard":
			r.Action = firemon.PolicyRouteDiscard
			return
		case "no-pbf":
			r.Action = firemon.PolicyRouteBypass
			return
		}
	}
	switch values[1] {
	case "egress-interface":
		r.Interface = values[2]
	case "monitor":
		// A monitor profile can change forwarding even when the rule
		// stays enabled on failure. Offline input has no live path state.
		r.Conditions = append(r.Conditions, firemon.Criterion(firemon.ConditionOther, strings.Join(values, " ")))
	case "nexthop":
		if len(values) >= 4 && values[2] == "ip-address" {
			if a, err := netip.ParseAddr(values[3]); err == nil {
				r.NextHop = a
			}
		}
	}
}

// externalUses records the objects the rulebases the model does not
// evaluate refer to (qos, dos, decryption, authentication,
// application-override, tunnel-inspect, ...).
func (s *state) externalUses() {
	for _, base := range slices.Sorted(maps.Keys(s.others)) {
		book := s.others[base]
		site := firemon.UseSiteQoS
		if base != "qos" {
			site = firemon.UseSiteOther
		}
		for _, d := range book.drafts {
			id := base + " " + d.name
			s.cfg.ExternalConstructs = append(s.cfg.ExternalConstructs, firemon.Use{Site: site, ID: id})
			for _, attr := range d.attrs {
				s.externalAttr(site, id, attr)
			}
		}
	}
}

// externalAttr records the object names of one rule attribute.
func (s *state) externalAttr(site firemon.UseSite, id string, attr []string) {
	if len(attr) == 0 {
		return
	}
	var kind firemon.ObjectKind
	switch attr[0] {
	case "source", "destination":
		kind = firemon.ObjectKindAddress
	case "service":
		kind = firemon.ObjectKindService
	case "schedule":
		kind = firemon.ObjectKindSchedule
	default:
		return
	}
	for _, v := range anyless(attr[1:]) {
		if v == "application-default" || (kind == firemon.ObjectKindAddress && !s.isAddressName(v)) {
			continue
		}
		s.cfg.ExternalUses = append(s.cfg.ExternalUses, firemon.ExternalUse{Site: site, ID: id, Kind: kind, Name: v})
	}
}

func (s *state) isAddressName(v string) bool {
	_, a := s.addresses[v]
	_, g := s.groups[v]
	return a || g
}
