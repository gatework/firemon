package access

import (
	"cmp"
	"math"
	"slices"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// Hop is one firewall on a flow's way and what decides the flow there.
type Hop struct {
	Cluster         string           `json:"-"`
	ClusterID       string           `json:"cluster_id,omitempty"`
	EvaluatedMember inventory.Device `json:"evaluated_member"`
	// From and To are shared by every decision. A flow spanning multiple
	// zone pairs carries the zones on each decision instead.
	From string `json:"from,omitempty"`
	To   string `json:"to,omitempty"`
	// Decisions are the rules (or the default action) deciding the flow on
	// this firewall, in rule order; usually one.
	Decisions []HopDecision `json:"decisions"`
	// Via names the earlier firewall whose NAT translated the flow, and
	// the traffic this firewall sees.
	Via []Via `json:"via,omitempty"`
	// A decision can leave the requested scope uncovered even if it
	// permits the application inferred for the current query.
	changeCandidates []policySlice
}

type policySlice struct {
	from, to     string
	applications []string
	space        traffic.Region
}

// Via is the NAT hand-off a hop receives the flow through.
type Via struct {
	Cluster    string `json:"cluster"`
	Translated string `json:"translated"`
}

// HopDecision is one rule deciding (part of) a flow on a firewall.
type HopDecision struct {
	From       string        `json:"from,omitempty"`
	To         string        `json:"to,omitempty"`
	Outcome    query.Outcome `json:"outcome"`
	RuleID     string        `json:"rule_id,omitempty"` // empty for the default action
	Name       string        `json:"name,omitempty"`
	RuleNumber int           `json:"rule_number,omitempty"` // one-based
	Traffic    string        `json:"traffic"`
	// Possible lists earlier rules whose match could not be settled on an observed path.
	Possible []string `json:"possible_rules,omitempty"`
	spaces   []traffic.Space
}

// hopRank places a firewall on a flow: 0 owns its source, 2 its
// destination (or receives it through NAT), 1 is transit.
func hopRank(c inventory.Crossing, src, dst traffic.AddressSet) int {
	ownsSrc, ownsDst := false, false
	for _, b := range c.Basis {
		if b.Source && b.Addresses.Overlaps(src) {
			ownsSrc = true
		}
		if !b.Source && b.Addresses.Overlaps(dst) {
			ownsDst = true
		}
	}
	switch {
	case ownsSrc && !(ownsDst && len(c.Upstream) > 0):
		return 0
	case ownsDst || len(c.Upstream) > 0:
		return 2
	default:
		return 1
	}
}

// hopOf collects the decisions of one crossing on a flow. A crossing
// receiving the flow through an earlier firewall's NAT evaluates its
// translation. Decisions are in policy terms: on a path whose policy
// addresses differ from the original ones, the sources and services still
// narrow them to the flow, the destinations do not.
func hopOf(c inventory.Crossing, fw *firemon.Firewall, parts []inventory.Arrival, f *Flow) (Hop, bool) {
	h := Hop{Cluster: c.Cluster, ClusterID: c.ClusterID, EvaluatedMember: c.EvaluatedMember()}
	var arriving traffic.Region
	for _, part := range parts {
		arriving = arriving.Add(part.Space)
		if part.Via != "" {
			h.Via = append(h.Via, Via{Cluster: part.Via, Translated: part.Space.String()})
		}
	}
	found := h.addIncomplete(c, f, arriving)
	for _, p := range c.Dropped {
		if (f.Domain == "" && len(p.DstDomains) == 0) || slices.Contains(p.DstDomains, f.Domain) {
			hit := arriving.Intersect(traffic.Space{Src: p.Src, Dst: p.Dst, Service: p.Service})
			if !hit.IsEmpty() {
				found = true
				h.addDecision(HopDecision{Outcome: query.OutcomeDefault}, hit.Spaces())
			}
		}
	}
	for _, gap := range c.ZoneGaps {
		if hit := arriving.Intersect(gap.Traffic); gap.Domain == f.Domain && !hit.IsEmpty() {
			found = true
			h.addDecision(HopDecision{Outcome: query.OutcomeUnknown}, hit.Spaces())
		}
	}
	for _, conflict := range c.ZoneConflicts {
		if hit := arriving.Intersect(conflict.Space); conflict.Domain == f.Domain && !hit.IsEmpty() {
			found = true
			h.addDecision(HopDecision{Outcome: query.OutcomeUnknown}, hit.Spaces())
		}
	}
	for _, p := range c.Paths {
		if p.Domain != f.Domain {
			continue
		}
		hits := arriving.Intersect(p.Original)
		if hits.IsEmpty() {
			continue
		}
		found = true
		h.addPath(fw, p, hits, f)
	}
	return h, found
}

// finishDecisions lifts a shared zone pair to the device heading only when
// it applies to every traffic slice, including any unresolved paths.
func (h *Hop) finishDecisions() {
	if len(h.Decisions) == 0 {
		return
	}
	order := func(d HopDecision) int {
		if d.RuleID == "" {
			return math.MaxInt // the default action decides last
		}
		return d.RuleNumber
	}
	slices.SortStableFunc(h.Decisions, func(a, b HopDecision) int { return cmp.Compare(order(a), order(b)) })
	first := h.Decisions[0]
	shared := !slices.ContainsFunc(h.Decisions, func(d HopDecision) bool { return d.From != first.From || d.To != first.To })
	if shared {
		h.From, h.To = first.From, first.To
	}
	for i := range h.Decisions {
		d := &h.Decisions[i]
		d.Traffic, d.spaces = boundedText(d.spaces), nil
		if shared {
			d.From, d.To = "", ""
		}
	}
}

// addIncomplete keeps missing paths visible even when every evaluated rule allows.
func (h *Hop) addIncomplete(c inventory.Crossing, f *Flow, arriving traffic.Region) bool {
	found := false
	if c.Incomplete {
		for _, part := range c.Parts {
			if len(part.DstDomains) == 0 && f.Domain != "" || len(part.DstDomains) > 0 && !slices.Contains(part.DstDomains, f.Domain) {
				continue
			}
			space := traffic.Space{Src: part.Src, Dst: part.Dst, Service: part.Service}
			if space.Service.IsEmpty() {
				space.Service = f.space.Service
			}
			if space.Dst.IsEmpty() && f.Domain != "" {
				space.Dst = traffic.AnyAddress()
			}
			if hit := arriving.Intersect(space); !hit.IsEmpty() {
				found = true
				h.addDecision(HopDecision{Outcome: query.OutcomeUnknown}, hit.Spaces())
			}
		}
	}
	return found
}

// addPath records the exact policy decisions for packets arriving on p.
func (h *Hop) addPath(fw *firemon.Firewall, p query.Path, hits traffic.Region, f *Flow) {
	f.ExplicitApplications = f.ExplicitApplications || (p.Application != "" && !p.AppInferred)
	for _, a := range flowApps(p) {
		if fw != nil {
			a = fw.ApplicationDisplay(a)
		}
		f.Applications = append(f.Applications, a)
	}
	for _, packet := range hits.Spaces() {
		// Security policy can inspect the destination and port after
		// DNAT; narrow each original packet to the same policy stage.
		seen := p.PolicyPart(packet)
		for _, d := range p.Decisions {
			if part := d.Space.Intersect(seen); !part.IsEmpty() {
				h.recordChangeCandidate(p, d, part)
				decision := hopDecision(p, d)
				h.addDecision(decision, part.Spaces())
			}
		}
	}
}

func (h *Hop) recordChangeCandidate(p query.Path, d query.Decision, part traffic.Region) {
	if d.Outcome == query.OutcomePermit {
		if !p.AppInferred || d.Rule == nil || len(d.Rule.Applications()) == 0 && !d.Rule.DefaultPorts() {
			return
		}
	}
	// A port-only request must not acquire the inferred application as
	// an approval selector when merged with an explicit application.
	s := policySlice{from: p.From, to: p.To, space: part}
	if !p.AppInferred {
		s.applications = flowApps(p)
	}
	h.changeCandidates = append(h.changeCandidates, s)
}

func hopDecision(p query.Path, d query.Decision) HopDecision {
	out := HopDecision{From: p.From, To: p.To, Outcome: d.Outcome}
	if r := d.Rule; r != nil {
		out.RuleID, out.Name, out.RuleNumber = r.ID(), r.Spec().Name, r.RuleNumber()
	}
	return out
}

func flowApps(p query.Path) []string {
	switch {
	case len(p.AppFamily) > 0:
		return p.AppFamily
	case p.Application != "":
		return []string{p.Application}
	default:
		return nil
	}
}

func (h *Hop) addDecision(decision HopDecision, spaces []traffic.Space) {
	for i := range h.Decisions {
		d := &h.Decisions[i]
		if d.RuleID == decision.RuleID && d.Outcome == decision.Outcome && d.From == decision.From && d.To == decision.To {
			d.spaces = append(d.spaces, spaces...)
			return
		}
	}
	decision.spaces = spaces
	h.Decisions = append(h.Decisions, decision)
}
