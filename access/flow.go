package access

import (
	"cmp"
	"math"
	"slices"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// FlowStatus is the answer for one flow across every firewall it crosses.
type FlowStatus uint8

// Flow statuses.
const (
	FlowUnset FlowStatus = iota
	// FlowAllowed: every firewall on the way permits the flow.
	FlowAllowed
	// FlowNoFirewall: the flow crosses no firewall of the inventory.
	FlowNoFirewall
	// FlowNeedChange: access rules or a missing NAT mapping require a change.
	FlowNeedChange
	// FlowIndeterminate: a firewall cannot be evaluated offline for it.
	FlowIndeterminate
	// FlowUnlocated: no firewall of the inventory owns either end.
	FlowUnlocated
)

// String returns the status name used in JSON output.
func (s FlowStatus) String() string {
	switch s {
	case FlowUnset:
		return "unset"
	case FlowAllowed:
		return "allowed"
	case FlowNoFirewall:
		return "no-firewall"
	case FlowNeedChange:
		return "need-change"
	case FlowIndeterminate:
		return "indeterminate"
	case FlowUnlocated:
		return "unlocated"
	default:
		return "invalid"
	}
}

// MarshalText implements encoding.TextMarshaler.
func (s FlowStatus) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// Flow is one source item to one destination item of the request, the
// unit an operator asks about, with each firewall it crosses in order.
type Flow struct {
	Domain     string `json:"domain,omitempty"`
	Src        string `json:"src"`
	Dst        string `json:"dst"`
	Service    string `json:"service"`
	InputIssue string `json:"input_issue,omitempty"`
	// Applications are those the firewalls identify the flow as (inferred
	// from the ports unless the request named them).
	Applications []string `json:"applications,omitempty"`
	// ExplicitApplications distinguishes application targets named in the request from port-based inference.
	ExplicitApplications bool       `json:"explicit_applications,omitempty"`
	Hops                 []Hop      `json:"hops,omitempty"`
	Status               FlowStatus `json:"status"`
	// Publication describes a missing or unresolved mapping to the requested server.
	Publication *Publication `json:"publication,omitempty"`
	// Inside names the firewall and zone both ends sit behind when the flow
	// crosses no firewall.
	Inside        *Inside       `json:"inside,omitempty"`
	space         traffic.Space // the flow as asked
	partialPermit bool          // a common permitted subset was proved on all hops
}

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
	// space is the flow as this firewall sees it (translated by NAT
	// upstream).
	space            traffic.Region
	policyTranslated bool // policy decisions use a different coordinate system than device ingress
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

// maxFlows bounds the expansion of address lists. Named targets stay distinct.
const maxFlows = 64

// FlowMatrix describes the original endpoint combinations and an optional
// bounded page. Assessment.Flows continues to summarize the entire ticket.
type FlowMatrix struct {
	Sources      int    `json:"source_items"`
	Destinations int    `json:"destination_items"`
	Pairs        int    `json:"combinations"`
	SummaryItems int    `json:"summary_items"`
	Aggregated   bool   `json:"aggregated"`
	PageSize     int    `json:"page_size"`
	Pages        int    `json:"pages"`
	Page         int    `json:"page,omitempty"`
	First        int    `json:"first_item,omitempty"`
	Items        []Flow `json:"items,omitempty"`
}

// WithFlowMatrix attaches the whole-ticket summary and the requested
// source-major page. A page begins at 1; zero requests just the summary.
// Paging does not change device counts, plan proofs or the ticket verdict.
func (r Assessment) WithFlowMatrix(t inventory.Trace, fws map[string]*firemon.Firewall, srcs, dsts []traffic.AddressSet, service traffic.ServiceSet, page int) Assessment {
	r = r.WithFlows(Flows(t, fws, srcs, dsts, service))
	attachMatchedRequests(r.Firewalls, t, r.Flows)
	m := &FlowMatrix{Sources: len(srcs), Destinations: len(dsts) + len(t.Domains), PageSize: maxFlows, Page: page, SummaryItems: len(r.Flows)}
	m.Pairs = m.Sources * m.Destinations
	m.Aggregated = m.Pairs > maxFlows
	m.Pages = (m.Pairs + maxFlows - 1) / maxFlows
	r.FlowMatrix = m
	if m.Aggregated {
		for i := range r.Firewalls {
			r.Firewalls[i].FlowCounts.Aggregated = true
		}
	}
	if page <= 0 || page > m.Pages {
		return r
	}
	plans := publicationPlans(r.Firewalls)
	start := (page - 1) * maxFlows
	m.First = start + 1
	for i := start; i < min(start+maxFlows, m.Pairs); i++ {
		src, j := srcs[i/m.Destinations], i%m.Destinations
		var dst traffic.AddressSet
		var domain string
		if j < len(dsts) {
			dst = dsts[j]
		} else {
			target := t.Domains[j-len(dsts)]
			dst, domain = target.Addresses, target.Name
			if dst.IsEmpty() {
				dst = traffic.AnyAddress()
			}
		}
		f, ok := flowOf(t, fws, src, dst, service, domain)
		if !ok && f.InputIssue != "same_endpoint" {
			f.Status = FlowUnlocated
		}
		m.Items = append(m.Items, publishedFlow(f, plans))
	}
	return r
}

// Flows splits the request into its source and destination items and
// follows each pair through the firewalls of the trace: source owners
// first, destination owners last.
//
// fws (by cluster) spells the applications the way each configuration does.
func Flows(t inventory.Trace, fws map[string]*firemon.Firewall, srcs, dsts []traffic.AddressSet, service traffic.ServiceSet) []Flow {
	if len(srcs)*(len(dsts)+len(t.Domains)) > maxFlows {
		srcs = []traffic.AddressSet{traffic.UnionAll(srcs...)}
		if len(dsts) > 0 {
			dsts = []traffic.AddressSet{traffic.UnionAll(dsts...)}
		}
	}
	var out []Flow
	for _, s := range srcs {
		for _, d := range dsts {
			if f, ok := flowOf(t, fws, s, d, service, ""); ok || len(srcs) == 1 && len(dsts) == 1 && len(t.Domains) == 0 && f.InputIssue == "same_endpoint" {
				out = append(out, f)
			}
		}
		for _, target := range t.Domains {
			dst := target.Addresses
			if dst.IsEmpty() {
				dst = traffic.AnyAddress()
			}
			if f, ok := flowOf(t, fws, s, dst, service, target.Name); ok {
				out = append(out, f)
			}
		}
	}
	return out
}

func flowOf(t inventory.Trace, fws map[string]*firemon.Firewall, src, dst traffic.AddressSet, service traffic.ServiceSet, domain string) (Flow, bool) {
	f := Flow{Src: src.String(), Dst: cmp.Or(domain, dst.String()), Domain: domain, Service: service.String(), space: traffic.Space{Src: src, Dst: dst, Service: service}}
	if src.IsEmpty() || dst.IsEmpty() {
		return f, false
	}
	// Equal networks can contain endpoints on different sides of a firewall.
	_, singleHost := src.Single()
	switch {
	case domain == "" && singleHost && src.Equal(dst):
		f.InputIssue, f.Status = "same_endpoint", FlowNoFirewall
		return f, false
	case !src.SharesFamily(dst):
		f.Status, f.InputIssue = FlowUnlocated, "address_family_mismatch"
		return f, true
	}
	type ordered struct {
		hop       Hop
		rank, seq int
	}
	var hops []ordered
	missing := slices.ContainsFunc(t.UnlocatedDomains, func(g inventory.DomainGap) bool {
		return g.Domain == domain && g.Src.Overlaps(src) && g.Service.Overlaps(service)
	})
	unknown := slices.ContainsFunc(t.ZoneGaps, func(g inventory.ZoneGap) bool { return g.Domain == domain && g.Traffic.Overlaps(f.space) })
	denied := false
	arrivals := arrivalsFor(t, f.space, domain)
	for _, c := range t.Crossings {
		h, ok := hopOf(c, fws[c.Cluster], arrivals[c.Cluster], &f)
		if !ok {
			continue
		}
		for _, d := range h.Decisions {
			switch d.Outcome {
			case query.OutcomeUnknown, query.OutcomeUnset:
				unknown = true
			case query.OutcomeDeny, query.OutcomeDefault:
				denied = true
			case query.OutcomePermit:
			}
		}
		hops = append(hops, ordered{h, hopRank(c, src, dst), c.Seq})
	}
	// Per flow: the firewall owning its source first, the one owning its
	// destination last; between them (transit) the order routes hand the
	// traffic on. Two firewalls routing to each other carry flows both
	// ways, which only ownership tells apart.
	slices.SortStableFunc(hops, func(a, b ordered) int { return cmp.Or(cmp.Compare(a.rank, b.rank), cmp.Compare(a.seq, b.seq)) })
	for _, h := range hops {
		f.Hops = append(f.Hops, h.hop)
	}
	switch {
	case missing && !unknown && len(f.Hops) == 0:
		f.Status = FlowUnlocated
	case missing || unknown:
		f.Status = FlowIndeterminate
	case denied:
		f.Status = FlowNeedChange
	case len(f.Hops) > 0:
		f.Status = FlowAllowed
	default:
		for _, in := range t.Inside {
			if in.Domain == domain && in.Traffic(f.space.Service).ContainsSpace(f.space) {
				f.Inside = &Inside{Cluster: in.Cluster, Zone: in.Zone, Traffic: f.Src + " -> " + f.Dst}
				f.Status = FlowNoFirewall
				return f, true
			}
		}
		f.Status = FlowUnlocated
	}
	finishFlowPolicy(&f)
	return f, true
}

// finishFlowPolicy uses exact decision spaces before formatting them for the report.
func finishFlowPolicy(f *Flow) {
	f.Applications = foldApps(f.Applications)
	if f.Status == FlowNeedChange && len(f.Hops) > 1 {
		f.partialPermit = commonPermit(f.space, f.Hops)
	}
	for i := range f.Hops {
		f.Hops[i].finishDecisions()
	}
}

// PartiallyAllowed reports a denied multihop flow with a proven permitted subset.
func (f Flow) PartiallyAllowed() bool {
	return f.Status == FlowNeedChange && f.partialPermit
}

// policyVerdict summarizes the current first-match decisions common to this client flow.
func (f Flow) policyVerdict() query.Verdict {
	switch f.Status {
	case FlowUnlocated, FlowIndeterminate, FlowUnset:
		return query.VerdictIndeterminate
	case FlowNoFirewall:
		return query.VerdictUnset
	case FlowAllowed:
		return query.VerdictAllowed
	case FlowNeedChange:
		if f.Publication != nil {
			if f.Publication.PlanStatus == design.NATStatusAdded {
				return query.VerdictDenied
			}
			return query.VerdictIndeterminate
		}
		if f.partialPermit {
			return query.VerdictPartial
		}
		if len(f.Hops) == 1 && slices.ContainsFunc(f.Hops[0].Decisions, func(d HopDecision) bool { return d.Outcome == query.OutcomePermit }) {
			return query.VerdictPartial
		}
		return query.VerdictDenied
	}
	return query.VerdictIndeterminate
}

// commonPermit compares packet sets only where policy and client coordinates agree.
// If their intersection cannot be established, keep the observed denials without
// claiming that any part of the request passed every firewall.
func commonPermit(space traffic.Space, hops []Hop) bool {
	const maxPieces = 128
	common := traffic.NewRegion(space)
	for _, h := range hops {
		if h.policyTranslated || len(h.Via) != 0 {
			return false
		}
		var permitted traffic.Region
		for _, d := range h.Decisions {
			for _, part := range d.spaces {
				if d.Outcome == query.OutcomePermit {
					permitted = permitted.Add(part)
				} else {
					common = common.Subtract(part)
				}
				if common.IsEmpty() || common.Len() > maxPieces || permitted.Len() > maxPieces {
					return false
				}
			}
		}
		var next traffic.Region
		for _, part := range common.Spaces() {
			next = next.Union(permitted.Intersect(part))
			if next.Len() > maxPieces {
				return false
			}
		}
		if next.IsEmpty() {
			return false
		}
		common = next
	}
	return !common.IsEmpty()
}

// arrival keeps the chain that maps the requested packets to one member's
// input, so a second NAT can replace just its part of the original flow.
type arrival struct {
	space traffic.Space
	chain []query.Translation
	via   string
}

func arrivalsFor(t inventory.Trace, original traffic.Space, domain string) map[string][]arrival {
	byCluster := make(map[string]inventory.Crossing, len(t.Crossings))
	for _, c := range t.Crossings {
		byCluster[c.Cluster] = c
	}
	cache := make(map[string][]arrival, len(t.Crossings))
	var at func(string) []arrival
	at = func(cluster string) []arrival {
		if arrived, ok := cache[cluster]; ok {
			return arrived
		}
		cache[cluster] = []arrival{{space: original}} // bounds route cycles
		remaining := traffic.NewRegion(original)
		var arrived []arrival
		for _, u := range byCluster[cluster].Upstream {
			if u.Domain != domain {
				continue
			}
			for _, parent := range at(u.Cluster) {
				part := parent.space.Intersect(u.Original)
				if part.IsEmpty() {
					continue
				}
				before := part
				for _, change := range slices.Backward(parent.chain) {
					before = change.Before(before)
				}
				remaining = remaining.Subtract(before)
				if u.Translated.IsEmpty() {
					continue
				}
				arrived = append(arrived, arrival{space: u.Forward(part), via: u.Cluster, chain: append(slices.Clip(parent.chain), u.Translation)})
			}
		}
		for _, s := range remaining.Spaces() {
			arrived = append(arrived, arrival{space: s})
		}
		cache[cluster] = arrived
		return arrived
	}
	for _, c := range t.Crossings {
		at(c.Cluster)
	}
	return cache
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
func hopOf(c inventory.Crossing, fw *firemon.Firewall, parts []arrival, f *Flow) (Hop, bool) {
	h := Hop{Cluster: c.Cluster, ClusterID: c.ClusterID, EvaluatedMember: c.EvaluatedMember()}
	var arriving traffic.Region
	for _, part := range parts {
		arriving = arriving.Add(part.space)
		if part.via != "" {
			h.Via = append(h.Via, Via{Cluster: part.via, Translated: part.space.String()})
		}
	}
	h.space = arriving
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
		h.policyTranslated = h.policyTranslated || !p.Original.Equal(p.Policy)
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
				decision := hopDecision(p, d)
				h.addDecision(decision, part.Spaces())
			}
		}
	}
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

// FlowCounts are the flows crossing one firewall by what it does to them.
type FlowCounts struct {
	// Aggregated counts summary ranges instead of individual endpoint pairs.
	Aggregated bool `json:"aggregated,omitempty"`
	Allowed    int  `json:"allowed"`
	NeedChange int  `json:"need_change"`
	Unknown    int  `json:"unknown"`
}

// WithFlows returns the report with its flows, counting on each firewall
// the flows it permits, denies (so needs a change) or cannot decide.
func (r Assessment) WithFlows(flows []Flow) Assessment {
	publications := publicationPlans(r.Firewalls)
	if len(publications) > 0 {
		flows = slices.Clone(flows)
		for i, f := range flows {
			flows[i] = publishedFlow(f, publications)
		}
	}
	r.Flows = flows
	r.Firewalls = slices.Clone(r.Firewalls)
	for i := range r.Firewalls {
		fw := &r.Firewalls[i]
		var c FlowCounts
		for _, f := range flows {
			for _, h := range f.PolicyHops() {
				if h.Cluster != fw.Cluster {
					continue
				}
				status := FlowAllowed
				switch hopOutcome(h) {
				case query.OutcomePermit:
				case query.OutcomeUnknown, query.OutcomeUnset:
					status = FlowIndeterminate
				case query.OutcomeDeny, query.OutcomeDefault:
					status = FlowNeedChange
				}
				switch publicationStatus(publications[h.Cluster], status) {
				case FlowAllowed:
					c.Allowed++
				case FlowNeedChange:
					c.NeedChange++
				case FlowIndeterminate, FlowUnlocated, FlowUnset, FlowNoFirewall:
					c.Unknown++
				}
			}
		}
		fw.FlowCounts = c
	}
	r.Devices = deviceViews(r)
	return r
}

// hopOutcome is the worst outcome of a hop: unknown, then denied, then
// permitted.
func hopOutcome(h Hop) query.Outcome {
	out := query.OutcomePermit
	for _, d := range h.Decisions {
		switch d.Outcome {
		case query.OutcomeUnknown, query.OutcomeUnset:
			return query.OutcomeUnknown
		case query.OutcomeDeny, query.OutcomeDefault:
			out = query.OutcomeDeny
		case query.OutcomePermit:
		}
	}
	return out
}

// foldApps sorts application names and keeps one spelling of each,
// ignoring case: firewalls of one request may spell them differently.
func foldApps(apps []string) []string {
	out := slices.Clone(apps)
	slices.SortFunc(out, func(a, b string) int { return cmp.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return slices.CompactFunc(out, strings.EqualFold)
}
