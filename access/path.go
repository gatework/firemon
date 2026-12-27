package access

import (
	"net/netip"
	"slices"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// Path summarizes one path through a firewall.
type Path struct {
	// Original, Policy and Translated are the member ingress, ACL and egress coordinates.
	Original            traffic.Space `json:"original"`
	Policy              traffic.Space `json:"policy"`
	Translated          traffic.Space `json:"translated"`
	VirtualRouter       string        `json:"virtual_router,omitempty"`
	EgressVirtualRouter string        `json:"egress_virtual_router,omitempty"`
	From                string        `json:"from"`
	To                  string        `json:"to"`
	Ingress             string        `json:"ingress,omitempty"`
	Egress              string        `json:"egress,omitempty"`
	Domain              string        `json:"domain,omitempty"`
	Application         string        `json:"application,omitempty"`
	// Applications are those matched against rules; AppInferred that they
	// were inferred from the ports, AppUnidentified that the ports belong
	// to no standard application.
	Applications      []string                  `json:"applications,omitempty"`
	AppInferred       bool                      `json:"app_inferred,omitempty"`
	AppDecisive       bool                      `json:"app_decisive,omitempty"`
	DeviceDNS         []firemon.DeviceDNSRecord `json:"device_dns,omitempty"`
	DNSExclusions     []query.DNSExclusion      `json:"dns_exclusions,omitempty"`
	AppUnidentified   bool                      `json:"app_unidentified,omitempty"`
	PolicyForwarded   bool                      `json:"policy_forwarded,omitempty"`
	PolicyNextHop     netip.Addr                `json:"policy_next_hop,omitzero"`
	BypassPolicyRoute string                    `json:"bypass_policy_route,omitempty"`
	PolicyRoute       string                    `json:"policy_route,omitempty"`
	Conditions        []query.Condition         `json:"conditions,omitempty"`
	DomainMatches     []DomainMatch             `json:"domain_matches,omitempty"`
	// ConditionalHits identify the first matching rules for the portions of
	// traffic decided on this policy-routing branch.
	ConditionalHits []PathHit      `json:"conditional_hits,omitempty"`
	NAT             []NAT          `json:"nat,omitempty"`
	NATSkipped      []query.NATRef `json:"nat_skipped,omitempty"`
	// AppPorts explains exclusions proven by an application-default service.
	AppPorts []AppPorts    `json:"app_ports,omitempty"`
	Verdict  query.Verdict `json:"verdict"`
}

// DomainMatch identifies the configured destination pattern on this path.
type DomainMatch struct {
	RuleNumber int      `json:"rule_number,omitempty"`
	RuleID     string   `json:"rule_id"`
	Patterns   []string `json:"patterns"`
}

// PathHit gives the deciding rule if earlier unresolved rules do not match.
type PathHit struct {
	RuleNumber      int                 `json:"rule_number,omitempty"`
	RuleID          string              `json:"rule_id"`
	Traffic         string              `json:"traffic"`
	Earlier         []string            `json:"earlier_possible_rules,omitempty"`
	EarlierDenies   []string            `json:"earlier_deny_rules,omitempty"`
	EarlierCriteria map[string][]string `json:"earlier_configured_criteria,omitempty"`
}

// AppPorts identifies the application-default rule and its known ports.
type AppPorts struct {
	RuleNumber   int      `json:"rule_number,omitempty"`
	RuleID       string   `json:"rule_id"`
	Name         string   `json:"name,omitempty"`
	Applications []string `json:"applications"`
	Ports        string   `json:"ports"`
}

// NAT records a translation, exemption or possible match on a path.
type NAT struct {
	// VirtualRouter identifies the physical NAT table when IDs are local.
	VirtualRouter string          `json:"virtual_router,omitempty"`
	Side          firemon.NATKind `json:"side"`
	RuleID        string          `json:"rule_id"`
	Static        bool            `json:"static,omitempty"`
	Translated    string          `json:"translated,omitempty"`
	Exempt        bool            `json:"exempt,omitempty"`
	// RuleNumber is the one-based position in the physical NAT table, or zero
	// for an uncertain entry.
	RuleNumber int    `json:"rule_number,omitempty"`
	Traffic    string `json:"traffic,omitempty"`
	Uncertain  bool   `json:"uncertain,omitempty"`
}

func pathSummary(p query.Path) Path {
	out := Path{
		Original: p.Original, Policy: p.Policy, Translated: p.Translated,
		From: p.From, To: p.To, Ingress: p.Ingress, Egress: p.Egress, Domain: p.Domain, Application: p.Application,
		Applications: p.AppFamily, AppInferred: p.AppInferred, AppDecisive: p.AppDecisive, AppUnidentified: p.AppUnidentified, DeviceDNS: p.DeviceDNS, DNSExclusions: p.DNSExclusions,
		VirtualRouter: p.VirtualRouter, EgressVirtualRouter: p.EgressVirtualRouter,
		PolicyForwarded: p.PolicyForwarded, PolicyNextHop: p.PolicyNextHop,
		BypassPolicyRoute: p.BypassPolicyRoute, PolicyRoute: p.PolicyRoute, Conditions: p.Conditions, NATSkipped: p.NATSkipped, Verdict: p.Verdict,
	}
	for _, d := range p.Decisions {
		if p.Domain != "" && d.Rule != nil {
			patterns := d.Rule.MatchingDomainPatterns(p.Domain, p.Policy.Dst)
			if len(patterns) > 0 && !slices.ContainsFunc(out.DomainMatches, func(m DomainMatch) bool {
				return m.RuleID == d.Rule.ID() && slices.Equal(m.Patterns, patterns)
			}) {
				out.DomainMatches = append(out.DomainMatches, DomainMatch{RuleID: d.Rule.ID(), RuleNumber: d.Rule.RuleNumber(), Patterns: patterns})
			}
		}
		if d.Rule == nil || (d.Outcome != query.OutcomePermit && d.Outcome != query.OutcomeDeny) ||
			len(p.Conditions)+len(d.Possible)+len(d.Assumed) == 0 && !(p.AppInferred && p.AppDecisive) {
			continue
		}
		h := PathHit{RuleID: d.Rule.ID(), RuleNumber: d.Rule.RuleNumber(), Traffic: describe(d.Space, p)}
		addEarlierRules(&h, d)
		out.ConditionalHits = append(out.ConditionalHits, h)
	}
	for _, a := range p.AppPorts {
		spec := a.Rule.Spec()
		out.AppPorts = append(out.AppPorts, AppPorts{RuleID: spec.ID, RuleNumber: a.Rule.RuleNumber(), Name: spec.Name, Applications: spec.Applications(), Ports: a.Ports.String()})
	}
	if h := p.DestinationNAT; h != nil {
		out.NAT = append(out.NAT, natLine(*h))
	}
	for _, h := range p.SourceNAT {
		out.NAT = append(out.NAT, natLine(h))
	}
	for _, h := range p.Exemptions {
		out.NAT = append(out.NAT, natLine(h))
	}
	for _, ref := range p.NATUncertain {
		n := NAT{RuleID: ref.ID(), Static: ref.Static != nil, Uncertain: true, Traffic: describe(traffic.NewRegion(p.Original), p)}
		if ref.Rule != nil {
			n.VirtualRouter = ref.Rule.Spec().VirtualRouter
		} else if ref.Static != nil {
			n.VirtualRouter = ref.Static.Spec().VirtualRouter
		}
		out.NAT = append(out.NAT, n)
	}
	return out
}

func addEarlierRules(h *PathHit, d query.Decision) {
	earlier := slices.Concat(d.Possible, d.Assumed)
	slices.SortFunc(earlier, func(a, b *firemon.SecurityRule) int { return a.RuleNumber() - b.RuleNumber() })
	for _, rule := range earlier {
		h.Earlier = append(h.Earlier, rule.ID())
		if rule.Action() == firemon.ActionDeny {
			h.EarlierDenies = append(h.EarlierDenies, rule.ID())
		}
		for _, criterion := range rule.Spec().Conditions {
			if criterion.Raw != "" {
				if h.EarlierCriteria == nil {
					h.EarlierCriteria = make(map[string][]string)
				}
				h.EarlierCriteria[rule.ID()] = append(h.EarlierCriteria[rule.ID()], criterion.Raw)
			}
		}
	}
}

func natLine(h query.NATHit) NAT {
	n := NAT{Side: h.Side, Translated: h.Translated.String()}
	if !h.Space.IsEmpty() {
		n.Traffic = compact(h.Space)
	}
	switch {
	case h.Rule != nil:
		spec := h.Rule.Spec()
		if h.Rule.Exempts() {
			n.Exempt, n.Translated = true, ""
		}
		n.RuleID, n.VirtualRouter, n.RuleNumber = spec.ID, spec.VirtualRouter, h.RuleNumber
	case h.Static != nil:
		spec := h.Static.Spec()
		n.RuleID, n.VirtualRouter, n.Static, n.RuleNumber = spec.ID, spec.VirtualRouter, true, h.RuleNumber
	}
	return n
}
