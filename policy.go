package firemon

import (
	"slices"
	"time"

	"github.com/gatework/firemon/traffic"
)

// SecurityRule is a compiled security rule: its match space resolved to exact sets
// and every reason the match is not exact recorded in Issues. A rule with
// issues is undecidable: evaluation must treat it as a possible match and
// never as a definite one.
//
// Rule values are immutable; Spec shares memory with the Firewall and must
// not be modified.
type SecurityRule struct {
	destinationDomains
	sourceDNS, destinationDNS []string

	ruleIndex      int
	spec           *SecurityRuleSpec // points into the firewall's private config
	match          traffic.Space
	bound          traffic.Space
	issues         []Issue  // every reason the match is inexact
	apps           []string // normalized application names
	appSet         []string // apps with the members of the groups they name, sorted
	appsIncomplete bool
	// certain is set when Match is certainly matched even though the rule
	// is undecidable: its unresolved parts can only add to the match.
	certain      bool
	schedule     *Schedule
	loc          *time.Location
	clockUnknown bool // UTC was only a parsing fallback for this timed rule
}

// DeviceDNSNames returns the read-only names of observed FQDNs used
// to resolve each selector, including those inherited through groups.
func (r *SecurityRule) DeviceDNSNames() (source, destination []string) {
	return r.sourceDNS, r.destinationDNS
}

// RuleNumber returns the one-based ordinal in the native rule table.
func (r *SecurityRule) RuleNumber() int { return r.ruleIndex + 1 }

// ID returns the device identifier of the rule.
func (r *SecurityRule) ID() string { return r.definition().ID }

// Spec returns the declarative rule. Its slices are shared and read-only.
func (r *SecurityRule) Spec() SecurityRuleSpec { return *r.definition() }

// Action returns the rule action.
func (r *SecurityRule) Action() Action { return r.definition().Action }

// Zones returns the source and destination zones; empty means any. The
// slices are shared and read-only.
func (r *SecurityRule) Zones() (from, to []string) {
	s := r.definition()
	return s.From, s.To
}

// Scope returns the zone-pair scope (PAN-OS rule-type).
func (r *SecurityRule) Scope() ZoneScope { return r.definition().Scope }

// DefaultPorts reports whether the services are the applications'
// standard ports.
func (r *SecurityRule) DefaultPorts() bool { return r.definition().DefaultPorts }

// Match returns the exact match space. When Issues is non-empty it is the
// part of the match that could be resolved.
func (r *SecurityRule) Match() traffic.Space { return r.match }

// Bound returns a space that certainly contains every packet the rule can
// match. For a decidable rule it equals Match; a dimension that could not
// be resolved exactly (unknown objects, domain names, dynamic groups) is
// widened to any, while criteria that only narrow the match (applications,
// users, URL categories) leave it unchanged.
func (r *SecurityRule) Bound() traffic.Space { return r.bound }

// Issues returns why the match space is not exact.
func (r *SecurityRule) Issues() []Issue { return slices.Clone(r.issues) }

// Decidable reports whether the match space is exact.
func (r *SecurityRule) Decidable() bool { return len(r.issues) == 0 }

// Certain returns the space the rule certainly matches: Match when the
// rule is decidable, or when every unresolved part (an unknown service in
// a list, a domain among addresses) can only add to it. An undecidable
// rule matches Certain for sure and Bound possibly.
func (r *SecurityRule) Certain() (traffic.Space, bool) {
	if r.Decidable() || r.certain {
		return r.match, true
	}
	return traffic.Space{}, false
}

// DecidableFor reports whether the rule is exact for a target that names
// its destination domain (domains) or its application (apps): those
// dimensions are then matched by name instead of being unknown.
func (r *SecurityRule) DecidableFor(domains, apps bool) bool {
	for _, is := range r.issues {
		switch {
		case domains && is.Kind == IssueKindDestinationDomain:
		case apps && is.Kind == IssueKindApplication:
		default:
			return false
		}
	}
	return true
}

// ConditionKinds returns an independent list of issues that can be settled
// by query inputs or explicit premises (ADR 0017).
func ConditionKinds() []IssueKind {
	return []IssueKind{IssueKindApplication, IssueKindUser, IssueKindURLCategory, IssueKindDomain, IssueKindDestinationDomain}
}

// Conditional reports whether a query can settle this kind of issue.
func (k IssueKind) Conditional() bool { return slices.Contains(ConditionKinds(), k) }

// Conditional reports a rule whose only unresolved parts are criteria a
// query settles (ConditionKinds): it is not exact, but neither is it
// undecidable.
func (r *SecurityRule) Conditional() bool {
	return !r.Decidable() && r.DecidableWithout(ConditionKinds()...)
}

// DecidableWithout reports whether every issue of the rule is of one of
// kinds: the rule is exact once those criteria are settled.
func (r *SecurityRule) DecidableWithout(kinds ...IssueKind) bool {
	for _, is := range r.issues {
		if !slices.Contains(kinds, is.Kind) {
			return false
		}
	}
	return true
}

// Applications returns the lowercase application names the rule matches;
// empty means any application.
func (r *SecurityRule) Applications() []string { return slices.Clone(r.apps) }

// MatchesApplication reports whether the rule admits application app.
func (r *SecurityRule) MatchesApplication(app string) bool {
	return r.MatchesAnyApplication([]string{app})
}

// Scheduled reports whether a schedule or validity window restricts the rule.
func (r *SecurityRule) Scheduled() bool {
	return r.schedule != nil || r.definition().Window != (TimeWindow{})
}

// Applies reports whether the rule is written for traffic from zone from to
// zone to. Empty zone lists match every zone.
func (r *SecurityRule) Applies(from, to string) bool {
	s := r.definition()
	return zoneMatches(s.From, from) && zoneMatches(s.To, to) && s.Scope.Allows(from, to)
}

// Ignored reports whether the rule never matches regardless of time: it is
// disabled, or incomplete.
func (r *SecurityRule) Ignored() bool {
	return r.spec == nil || r.spec.Disabled || r.spec.Incomplete != ""
}

// ActiveAt reports whether the rule is enabled and its schedule and window
// allow instant t.
func (r *SecurityRule) ActiveAt(t time.Time) bool {
	if r.Ignored() || r.clockUnknown {
		return false
	}
	local := t.In(cmpLoc(r.loc))
	if !r.definition().ActiveAt(local) {
		return false
	}
	return r.schedule == nil || r.schedule.ActiveAt(local)
}

// InactiveAt reports whether the rule certainly cannot match at instant t:
// it is disabled, outside its validity window, or outside a schedule the
// compiler could model. Unlike !ActiveAt it is safe for undecidable rules.
func (r *SecurityRule) InactiveAt(t time.Time) bool {
	if r.Ignored() {
		return true
	}
	if r.clockUnknown {
		return false
	}
	local := t.In(cmpLoc(r.loc))
	if !r.definition().ActiveAt(local) {
		return true
	}
	return r.schedule != nil && r.schedule.Unsupported == "" && !r.schedule.ActiveAt(local)
}

// ExpiredAt reports whether the rule can never become active again after
// instant t: its validity window has ended, or its schedule has only
// absolute windows that all ended.
func (r *SecurityRule) ExpiredAt(t time.Time) bool {
	if r.clockUnknown {
		return false
	}
	local := t.In(cmpLoc(r.loc))
	if end := r.definition().Window.End; !end.IsZero() && !local.Before(end) {
		return true
	}
	return r.schedule != nil && r.schedule.Unsupported == "" && r.schedule.ExpiredAt(local)
}

func (r *SecurityRule) definition() *SecurityRuleSpec {
	if r.spec == nil {
		return &SecurityRuleSpec{}
	}
	return r.spec
}

// NATRule is a compiled ordered translation or exemption.
type NATRule struct {
	ruleIndex      int
	spec           NATRuleSpec
	match          traffic.Space
	bound          traffic.Space
	src, dst       traffic.AddressSet // translated addresses per side
	srcMap, dstMap *StaticMapping
	issues         []string
}

// RuleNumber returns the one-based ordinal in the native rule table.
func (n *NATRule) RuleNumber() int { return n.ruleIndex + 1 }

// Spec returns the declarative rule. Its slices are shared and read-only.
func (n *NATRule) Spec() NATRuleSpec { return n.spec }

// Match returns the original packets the rule applies to.
func (n *NATRule) Match() traffic.Space { return n.match }

// Bound returns a space certainly containing every packet the rule can
// match, widening unresolvable dimensions to any.
func (n *NATRule) Bound() traffic.Space { return n.bound }

// Translates reports whether the rule rewrites the given side; an
// exemption (TranslationModeNone) counts as a decision on that side.
func (n *NATRule) Translates(side NATKind) bool {
	return n.translation(side).Mode != TranslationModeUnset
}

// Exempts reports whether the rule matches without translating anything.
func (n *NATRule) Exempts() bool {
	src, dst := n.spec.TranslatedSource.Mode, n.spec.TranslatedDestination.Mode
	if src == TranslationModeUnset && dst == TranslationModeUnset {
		return false
	}
	return (src == TranslationModeNone || src == TranslationModeUnset) && (dst == TranslationModeNone || dst == TranslationModeUnset)
}

// Translation returns the declarative translation of one side.
func (n *NATRule) Translation(side NATKind) Translation { return n.translation(side) }

// Translated returns the addresses one side is translated to. It is empty
// for TranslationModeNone, and for interface-address translation without a
// named interface, where the egress interface supplies the address.
func (n *NATRule) Translated(side NATKind) traffic.AddressSet {
	if side == NATKindSource {
		return n.src
	}
	return n.dst
}

// OffsetMapping returns the fixed host-offset correspondence, when this
// side uses a static translation. Real is the internal side in both directions.
func (n *NATRule) OffsetMapping(side NATKind) *StaticMapping {
	if side == NATKindSource {
		return n.srcMap
	}
	return n.dstMap
}

// Issues returns why the match or translation is not exact.
func (n *NATRule) Issues() []string { return slices.Clone(n.issues) }

// Decidable reports whether match and translation are exact.
func (n *NATRule) Decidable() bool { return len(n.issues) == 0 }

// InVirtualRouter reports whether the rule applies in routing context vr.
func (n *NATRule) InVirtualRouter(vr string) bool {
	return n.spec.VirtualRouter == "" || vr == "" || n.spec.VirtualRouter == vr
}

// AppliesFrom reports whether the rule is enabled for traffic entering
// from zone from.
func (n *NATRule) AppliesFrom(from string) bool {
	return !n.spec.Disabled && zoneMatches(n.spec.From, from)
}

// AppliesFromIgnoringState reports whether the rule's From zones admit
// zone from, whether or not the rule is enabled.
func (n *NATRule) AppliesFromIgnoringState(from string) bool { return zoneMatches(n.spec.From, from) }

// Applies reports whether the rule is written for traffic from zone from to
// zone to.
func (n *NATRule) Applies(from, to string) bool {
	return n.AppliesFrom(from) && zoneMatches(n.spec.To, to)
}

func (n *NATRule) translation(side NATKind) Translation {
	if side == NATKindSource {
		return n.spec.TranslatedSource
	}
	return n.spec.TranslatedDestination
}

// StaticMapping is a compiled one-to-one static NAT.
type StaticMapping struct {
	ruleIndex                  int
	spec                       StaticMappingSpec
	real                       traffic.AddressSet
	mapped                     traffic.AddressSet
	realUnknown, mappedUnknown bool
	issues                     []string
}

// RuleNumber returns the one-based ordinal in the native rule table.
func (m *StaticMapping) RuleNumber() int { return m.ruleIndex + 1 }

// Spec returns the declarative mapping.
func (m *StaticMapping) Spec() StaticMappingSpec { return m.spec }

// Real returns the internal addresses.
func (m *StaticMapping) Real() traffic.AddressSet { return m.real }

// Mapped returns the public addresses.
func (m *StaticMapping) Mapped() traffic.AddressSet { return m.mapped }

// MatchBounds returns upper bounds for the real and mapped addresses. Each
// operand is resolved independently so a wholly known side can exclude
// unrelated packets, even when the other side prevents exact translation.
func (m *StaticMapping) MatchBounds() (inside, mapped traffic.AddressSet) {
	inside, mapped = m.real, m.mapped
	if m.realUnknown {
		inside = traffic.AnyAddress()
	}
	if m.mappedUnknown {
		mapped = traffic.AnyAddress()
	}
	return inside, mapped
}

// Issues returns why the mapping cannot be applied exactly.
func (m *StaticMapping) Issues() []string { return slices.Clone(m.issues) }

// Decidable reports whether the mapping is exact.
func (m *StaticMapping) Decidable() bool { return len(m.issues) == 0 }

// Enabled reports whether the mapping is in effect.
func (m *StaticMapping) Enabled() bool { return !m.spec.Disabled && len(m.issues) == 0 }

// InVirtualRouter reports whether the mapping applies in routing context vr.
func (m *StaticMapping) InVirtualRouter(vr string) bool {
	return m.spec.VirtualRouter == "" || vr == "" || m.spec.VirtualRouter == vr
}

// AppliesInbound reports whether traffic entering from zone from to the
// mapped addresses is translated.
func (m *StaticMapping) AppliesInbound(from string) bool {
	return m.Enabled() && zoneMatches(m.spec.Zones, from)
}

// AppliesOutbound reports whether traffic from the real addresses entering
// from zone from and leaving to zone to is translated.
func (m *StaticMapping) AppliesOutbound(from, to string) bool {
	return m.Enabled() && zoneMatches(m.spec.From, from) && zoneMatches(m.spec.Zones, to)
}

// ToMapped translates the real addresses in s to their mapped counterparts.
// Addresses outside Real are dropped. An undecidable mapping has no exact result.
func (m *StaticMapping) ToMapped(s traffic.AddressSet) traffic.AddressSet {
	if !m.Decidable() {
		return traffic.AddressSet{}
	}
	return shiftSet(s.Intersect(m.real), m.real, m.mapped)
}

// ToReal translates the mapped addresses in s to their real counterparts.
// Addresses outside Mapped are dropped. An undecidable mapping has no exact result.
func (m *StaticMapping) ToReal(s traffic.AddressSet) traffic.AddressSet {
	if !m.Decidable() {
		return traffic.AddressSet{}
	}
	return shiftSet(s.Intersect(m.mapped), m.mapped, m.real)
}

func zoneMatches(zones []string, zone string) bool {
	return len(zones) == 0 || slices.Contains(zones, zone)
}
