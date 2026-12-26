package design

import (
	"slices"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// accessGap is what one zone pair must newly permit.
type accessGap struct {
	from, to        string
	original        traffic.Region        // authorized client tuples before destination NAT
	trafficToPermit traffic.Region        // policy-space packets to open
	scope           traffic.Region        // policy-space packets of the intent on this pair
	conflict        traffic.Region        // packets that must stay as they are: specific denies and undecidable parts
	firstDenyRule   *firemon.SecurityRule // first deny deciding the need; nil means end
	// bypass are the deny rules the new rules go before: definite denies
	// and denies that match applications, URL categories or users first.
	bypass []*firemon.SecurityRule
	// opens and keeps gather the disjoint pieces of one path for region
	// and conflict, merged once the path is classified.
	opens, keeps []traffic.Space
}

// needs collects, per zone pair, the packets to open, the conflicts to keep
// and the placement of new rules.
func (p *Planner) needs(res *query.Result, intent Intent, plan *Plan) []accessGap {
	if !res.Unrouted.IsEmpty() {
		plan.Unknown = append(plan.Unknown, "unrouted destinations "+res.Unrouted.String())
	}
	var out []accessGap
	for _, path := range res.Paths {
		i := slices.IndexFunc(out, func(n accessGap) bool { return n.from == path.From && n.to == path.To })
		if i < 0 {
			out = append(out, accessGap{from: path.From, to: path.To})
			i = len(out) - 1
		}
		n := &out[i]
		n.scope = n.scope.Add(path.Policy)
		n.original = n.original.Add(path.Original)
		if len(path.NATUncertain) > 0 {
			// The packets the rules see depend on NAT that cannot be
			// decided: nothing on this path is opened blindly.
			plan.Unknown = append(plan.Unknown, n.from+" -> "+n.to+": NAT may apply ("+natIDs(path.NATUncertain)+")")
			n.conflict = n.conflict.Add(path.Policy)
			continue
		}
		// The decisions of one path are disjoint: they are gathered on a
		// scratch need without overlap checks and merged once per path.
		scratch := accessGap{from: n.from, to: n.to, firstDenyRule: n.firstDenyRule, bypass: n.bypass}
		for _, d := range path.Decisions {
			p.classify(&scratch, d, intent, plan)
		}
		n.trafficToPermit = n.trafficToPermit.Union(traffic.DisjointRegion(scratch.opens...))
		n.conflict = n.conflict.Union(traffic.DisjointRegion(scratch.keeps...))
		n.firstDenyRule, n.bypass = scratch.firstDenyRule, scratch.bypass
	}
	if p.fw.Semantics().PortServicesOnly {
		for i := range out {
			p.dropPortless(&out[i], plan, intent)
		}
	}
	return slices.DeleteFunc(out, func(n accessGap) bool { return n.trafficToPermit.IsEmpty() })
}

var portProtocols = traffic.ProtocolService(traffic.ProtocolTCP).Union(traffic.ProtocolService(traffic.ProtocolUDP)).Union(traffic.ProtocolService(traffic.ProtocolSCTP))

// dropPortless retains a portless need when the requested application's
// default service expresses the entire piece exactly.
func (p *Planner) dropPortless(n *accessGap, plan *Plan, intent Intent) {
	var kept, unsupported []traffic.Space
	for _, s := range n.trafficToPermit.Spaces() {
		if p.applicationDefault(intent, s.Service) {
			kept = append(kept, s)
			continue
		}
		other := s
		other.Service = s.Service.Subtract(portProtocols)
		s.Service = s.Service.Intersect(portProtocols)
		kept, unsupported = append(kept, s), append(unsupported, other)
	}
	if rest := traffic.DisjointRegion(unsupported...); !rest.IsEmpty() {
		plan.Unknown = append(plan.Unknown, n.from+" -> "+n.to+": "+rest.String()+" needs an application match (no port service)")
		n.trafficToPermit = traffic.DisjointRegion(kept...)
	}
}

func (p *Planner) classify(n *accessGap, d query.Decision, intent Intent, plan *Plan) {
	if r := possibleDeny(d); r != nil {
		// Authorizing an explicit exception does not establish that an
		// unresolved identity, application or object matches the request.
		n.keeps = append(n.keeps, d.Space.Spaces()...)
		plan.Unknown = append(plan.Unknown, d.Space.String()+": deny rule "+r.ID()+" has unresolved match conditions")
		plan.Conflicts = append(plan.Conflicts, Conflict{RuleID: r.ID(), From: n.from, To: n.to, Space: d.Space, Text: d.Space.String()})
		return
	}
	outcome := d.Outcome
	switch {
	case outcome == query.OutcomeUnknown && onlyPermits(d.Possible):
		// Undecidable permit rules can only allow more; plan as if the
		// final decision applied and say so.
		outcome = d.FallbackOutcome
		if outcome != query.OutcomePermit {
			plan.Warnings = append(plan.Warnings, d.Space.String()+" may already be permitted by undecidable rules "+ruleIDs(d.Possible))
		}
	}
	switch outcome {
	case query.OutcomeDefault:
		n.opens = append(n.opens, d.Space.Spaces()...)
	case query.OutcomeDeny:
		if !intent.Override && !p.finalCatchAll(d.Rule, d.Space) {
			n.keeps = append(n.keeps, d.Space.Spaces()...)
			plan.Conflicts = append(plan.Conflicts, Conflict{RuleID: d.Rule.ID(), From: n.from, To: n.to, Space: d.Space, Text: d.Space.String()})
			return
		}
		n.opens = append(n.opens, d.Space.Spaces()...)
		n.goBefore(d.Rule)
	case query.OutcomeUnknown:
		// A rule that may match first could decide all of it, as an
		// application deny on a port no application claims (ADR 0017).
		plan.Unknown = append(plan.Unknown, n.from+" -> "+n.to+": "+d.Space.String()+" may be decided by rules "+ruleIDs(d.Possible))
		n.keeps = append(n.keeps, d.Space.Spaces()...) // never opened blindly
	case query.OutcomePermit, query.OutcomeUnset:
	}
}

func possibleDeny(d query.Decision) *firemon.SecurityRule {
	for _, rules := range [][]*firemon.SecurityRule{d.Possible, d.Assumed} {
		for _, r := range rules {
			if r.Action() == firemon.ActionDeny {
				return r
			}
		}
	}
	return nil
}

// goBefore places the need's new rules before deny rule r, when r comes
// earlier than the current place, and records that they bypass it.
func (n *accessGap) goBefore(r *firemon.SecurityRule) {
	if n.firstDenyRule == nil || r.RuleNumber() < n.firstDenyRule.RuleNumber() {
		n.firstDenyRule = r
	}
	if !slices.Contains(n.bypass, r) {
		n.bypass = append(n.bypass, r)
	}
}

func onlyPermits(rules []*firemon.SecurityRule) bool {
	for _, r := range rules {
		if r.Action() != firemon.ActionPermit {
			return false
		}
	}
	return len(rules) > 0
}

func ruleIDs(rules []*firemon.SecurityRule) string {
	ids := make([]string, len(rules))
	for i, r := range rules {
		ids[i] = r.ID()
	}
	return strings.Join(ids, ",")
}

// finalCatchAll identifies the terminal default-style deny. Other explicit
// denies require an authorized exception.
func (p *Planner) finalCatchAll(r *firemon.SecurityRule, affected traffic.Region) bool {
	m, s := r.Match(), r.Spec()
	if !r.Decidable() || r.Scheduled() || !m.Service.IsAny() ||
		len(s.From) != 0 || len(s.To) != 0 || s.Scope != firemon.ZoneScopeAny {
		return false
	}
	// A global IPv6 deny does not authorize bypassing specific IPv4
	// denies on the same rule, or vice versa.
	covered := false
	for _, family := range []traffic.AddressSet{traffic.AnyIPv4(), traffic.AnyIPv6()} {
		packets := traffic.Space{Src: family, Dst: family, Service: traffic.AnyService()}
		if affected.Overlaps(packets) {
			if !m.ContainsSpace(packets) {
				return false
			}
			covered = true
		}
	}
	for _, later := range p.fw.Rules()[r.RuleNumber():] {
		if !later.Ignored() {
			return false
		}
	}
	return covered
}
func natIDs(refs []query.NATRef) string {
	ids := make([]string, len(refs))
	for i, r := range refs {
		ids[i] = r.String()
	}
	return strings.Join(ids, ",")
}
