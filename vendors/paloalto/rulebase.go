package paloalto

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/gatework/firemon"
)

// rulebase records security and NAT rule statements for the second pass:
//
//	rulebase security rules NAME ATTRIBUTE VALUE...
//	rulebase nat rules NAME ATTRIBUTE VALUE...
//	rulebase default-security-rules rules intrazone-default|interzone-default action A
func (s *state) rulebase(p *path, st statement) {
	switch base := p.next(); base {
	case "security", "nat":
		if p.next() != "rules" {
			return
		}
		name := p.next()
		book := s.security
		if base == "nat" {
			book = s.nat
		}
		attr := p.value()
		if base == "security" && (name == "" || malformedSecurityAttribute(attr)) {
			// A malformed negation, list or zone can move matching traffic
			// outside the apparent bounds of the rest of the rule.
			s.diagnoseImpact(st, "malformed security rule attribute", firemon.DiagnosticPolicy)
		}
		book.add(name, st.first, attr)
	case "default-security-rules":
		s.defaultRules(p, st)
	default:
		// pbf, qos, dos, decryption, authentication, application-override,
		// tunnel-inspect, ...: pbf is modelled; for the others only their
		// references to objects matter.
		if p.next() != "rules" {
			return
		}
		name := p.next()
		book := s.pbf
		if base != "pbf" {
			if s.others[base] == nil {
				s.others[base] = newRulebook()
			}
			book = s.others[base]
		}
		book.add(name, st.first, p.value())
	}
}

// buildSecurityRules materializes the security rule drafts in order.
func (s *state) buildSecurityRules() {
	for _, d := range s.security.drafts {
		// PAN-OS logs at session end unless the rule says log-end no.
		r := firemon.SecurityRuleSpec{ID: d.name, Name: d.name, Log: firemon.Logging{End: true}}
		for _, attr := range d.attrs {
			s.securityAttribute(&r, attr)
			if slices.ContainsFunc(attr, multilineValue) {
				r.Unrestorable = true
			}
		}
		if r.Scope == firemon.ZoneScopeIntra && len(r.To) == 0 {
			r.To = slices.Clone(r.From) // intrazone rules leave "to" implied
		}
		s.cfg.Rules = append(s.cfg.Rules, r)
	}
}

func multilineValue(value string) bool { return strings.ContainsAny(value, "\r\n\t\x00") }

func malformedSecurityAttribute(attr []string) bool {
	if len(attr) == 0 {
		return true
	}
	values := attr[1:]
	switch attr[0] {
	case "disabled", "negate-source", "negate-destination":
		return !validSwitch(values)
	case "from", "to", "source", "destination", "application", "service", "schedule", "rule-type", "action",
		"source-user", "category", "hip-profiles", "source-hip", "destination-hip", "source-imei", "source-imsi", "source-nw-slice":
		return len(values) == 0 || slices.Contains(values, "")
	default:
		return false
	}
}

func (s *state) securityAttribute(r *firemon.SecurityRuleSpec, attr []string) {
	if malformedSecurityAttribute(attr) {
		r.Conditions = append(r.Conditions, firemon.Criterion(firemon.ConditionOther, "malformed security rule attribute", attr...))
		return
	}
	key, values := attr[0], attr[1:]
	switch key {
	case "from":
		r.From = append(r.From, anyless(values)...)
	case "to":
		r.To = append(r.To, anyless(values)...)
	case "source", "destination":
		s.addressAttribute(r, key, values)
	case "service":
		ruleServices(r, values)
	case "application":
		r.Conditions = firemon.AddApplications(r.Conditions, anyless(values)...)
	case "action":
		setSecurityAction(r, strings.Join(values, " "))
	case "disabled":
		r.Disabled = yes(values)
	case "negate-source":
		r.NegateSource = yes(values)
	case "negate-destination":
		r.NegateDestination = yes(values)
	case "schedule":
		r.Schedule = strings.Join(values, " ")
	case "description":
		r.Description = strings.Join(values, " ")
	case "rule-type":
		setRuleScope(r, values)
	case "log-start":
		r.Log.Start = yes(values)
	case "log-end":
		r.Log.End = yes(values)
	case "log-setting":
		r.Log.Forward = strings.Join(values, " ")
	case "profile-setting":
		profiles := inspection(values)
		if len(profiles) > 0 && len(inspectionLines("", profiles)) != len(profiles) {
			r.Unrestorable = true
		}
		r.Inspection = append(r.Inspection, profiles...)
	case "group-tag":
		r.Group = strings.Join(values, " ")
	case "source-user", "category", "hip-profiles", "source-hip", "destination-hip", "source-imei", "source-imsi", "source-nw-slice":
		if vs := anyless(values); len(vs) > 0 {
			r.Conditions = append(r.Conditions, firemon.Criterion(criterionKind(key), key+" "+strings.Join(vs, ","), vs...))
		}
	case "tag":
		r.Tags = addTags(r.Tags, values)
	case "uuid":
	// Device-assigned identities do not constrain matching.
	default:
		// A new criterion must never silently turn into an unconditional rule.
		r.Conditions = append(r.Conditions, firemon.Criterion(firemon.ConditionOther, "unknown security rule attribute", attr...))
	}
}

func setRuleScope(r *firemon.SecurityRuleSpec, values []string) {
	switch strings.Join(values, " ") {
	case "universal":
		r.Scope = firemon.ZoneScopeAny
	case "intrazone":
		r.Scope = firemon.ZoneScopeIntra
	case "interzone":
		r.Scope = firemon.ZoneScopeInter
	default:
		r.Conditions = append(r.Conditions, firemon.Criterion(firemon.ConditionOther, "unknown rule type", values...))
	}
}

func ruleServices(r *firemon.SecurityRuleSpec, values []string) {
	for _, v := range anyless(values) {
		if v == "application-default" {
			r.DefaultPorts = true
			continue
		}
		r.Services = append(r.Services, v)
	}
}

// criterionKind maps a PAN-OS rule attribute to the condition it is.
func criterionKind(key string) firemon.ConditionKind {
	switch key {
	case "source-user":
		return firemon.ConditionUser
	case "category":
		return firemon.ConditionURLCategory
	case "application":
		return firemon.ConditionApplication
	default:
		return firemon.ConditionOther
	}
}

// inspection reads "profile-setting group G" and "profile-setting profiles
// TYPE NAME" as inspection entries; an empty group is none.
func inspection(values []string) []string {
	switch {
	case len(values) >= 2 && values[0] == "group":
		return []string{"group " + strings.Join(values[1:], " ")}
	case len(values) >= 3 && values[0] == "profiles":
		return []string{values[1] + " " + strings.Join(values[2:], " ")}
	default:
		return nil
	}
}

// operands classifies rule address values: object and group names first,
// then inline addresses, prefixes and ranges. Unknown names stay named so
// compilation reports them.
func (s *state) operands(values []string) []firemon.AddressRef {
	var out []firemon.AddressRef
	for _, v := range anyless(values) {
		_, isAddr := s.addresses[v]
		_, isGroup := s.groups[v]
		if !isAddr && !isGroup {
			if e, ok := inlineEntry(v); ok {
				out = append(out, firemon.InlineAddress(e))
				continue
			}
		}
		out = append(out, firemon.NamedAddress(v))
	}
	return out
}

// addressAttribute reads a rule's source or destination.
func (s *state) addressAttribute(r *firemon.SecurityRuleSpec, key string, values []string) {
	if key == "source" {
		r.Source = append(r.Source, s.operands(values)...)
	} else {
		r.Destination = append(r.Destination, s.operands(values)...)
	}
	s.externalOperands(r, values)
}

// externalOperands notes the operands that are external lists or regions:
// their addresses are not in the configuration, so the side stays
// undecidable (they do not resolve) and the rule says why.
func (s *state) externalOperands(r *firemon.SecurityRuleSpec, values []string) {
	for _, v := range anyless(values) {
		if kind := s.externalKind(v); kind != "" {
			r.Conditions = append(r.Conditions, firemon.Criterion(firemon.ConditionOther, kind+" "+v, v))
		}
	}
}

// externalKind is "external-list" or "region" for such a name; a
// two-letter code no object defines is a predefined region.
func (s *state) externalKind(name string) string {
	if kind, ok := s.external[name]; ok {
		return kind
	}
	_, isAddr := s.addresses[name]
	_, isGroup := s.groups[name]
	if !isAddr && !isGroup && len(name) == 2 && strings.ToUpper(name) == name && strings.Trim(name, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") == "" {
		return "region"
	}
	return ""
}

func setSecurityAction(r *firemon.SecurityRuleSpec, text string) {
	r.Action, r.DenyResponse = securityAction(text)
	if r.Action == firemon.ActionUnset {
		r.Conditions = append(r.Conditions, firemon.Criterion(firemon.ConditionOther, "action "+text))
	}
}

func securityAction(text string) (firemon.Action, string) {
	switch text {
	case "allow":
		return firemon.ActionPermit, ""
	case "deny":
		return firemon.ActionDeny, ""
	case "drop", "reset-client", "reset-server", "reset-both":
		return firemon.ActionDeny, text
	default:
		return firemon.ActionUnset, ""
	}
}

// anyless drops the "any" keyword: an empty list means any.
func anyless(values []string) []string {
	return slices.DeleteFunc(slices.Clone(values), func(v string) bool { return v == "any" })
}

func validSwitch(values []string) bool {
	return len(values) == 1 && (values[0] == "yes" || values[0] == "no")
}

func yes(values []string) bool { return len(values) == 1 && values[0] == "yes" }

// hostAddresses rewrites interface addresses written with their mask to
// the host itself; object names pass unchanged.
func (s *state) hostAddresses(values []string) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = v
		if raw, ok := s.hostBits[v]; ok {
			// An address object written with the interface mask names
			// the interface address too.
			v = raw
		}
		if p, err := netip.ParsePrefix(v); err == nil {
			out[i] = netip.PrefixFrom(p.Addr(), p.Addr().BitLen()).String()
		}
	}
	return out
}

// defaultRules reads the actions of the predefined intrazone and interzone
// default rules.
func (s *state) defaultRules(p *path, st statement) {
	if p.next() != "rules" {
		return
	}
	rule := p.next()
	if p.next() != "action" {
		return
	}
	action, response := securityAction(p.scalar())
	if action == firemon.ActionUnset {
		s.diagnoseImpact(st, "unsupported default security rule action", firemon.DiagnosticPolicy)
	}
	sem := &s.cfg.Semantics
	switch rule {
	case "intrazone-default":
		sem.IntrazoneAction, sem.IntrazoneDenyResponse = action, response
	case "interzone-default":
		sem.InterzoneAction, sem.InterzoneDenyResponse = action, response
	}
}
