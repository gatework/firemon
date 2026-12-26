package access

import (
	"cmp"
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
	Domain           string `json:"domain,omitempty"`
	Src              string `json:"src"`
	Dst              string `json:"dst"`
	EffectiveService string `json:"effective_service,omitempty"`
	Service          string `json:"service"`
	InputIssue       string `json:"input_issue,omitempty"`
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
	PartialPermit bool          `json:"partially_allowed,omitempty"`
}

// An unplaced endpoint has no policy hop from which to recover the
// requested application. Preserve its selector even on a pending row.
func keepRequestedApplications(flows []Flow, apps []string) {
	if len(apps) == 0 {
		return
	}
	for i := range flows {
		if !flows[i].ExplicitApplications {
			flows[i].Applications = slices.Clone(apps)
			flows[i].ExplicitApplications = true
		}
	}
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
	arrivals := t.ArrivalsFor(f.space, domain)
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
	finishFlowPolicy(&f, t, arrivals)
	return f, true
}

// finishFlowPolicy uses exact decision spaces before formatting them for the report.
func finishFlowPolicy(f *Flow, t inventory.Trace, arrivals map[string][]inventory.Arrival) {
	f.Applications = foldApps(f.Applications)
	if f.ExplicitApplications && f.space.Service.IsAny() {
		var ports traffic.ServiceSet
		for _, c := range t.Crossings {
			for _, p := range c.Paths {
				if p.Domain != f.Domain {
					continue
				}
				for _, arrival := range arrivals[c.Cluster] {
					if !arrival.MatchesPath(&p) {
						continue
					}
					if client := arrival.Client(p.Original); !client.IsEmpty() {
						ports = ports.Union(client.Service)
					}
				}
			}
		}
		if !ports.IsEmpty() && !ports.IsAny() {
			f.EffectiveService = ports.String()
		}
	}
	if f.Status == FlowNeedChange {
		f.PartialPermit = t.CommonPermit(f.space, f.Domain, arrivals)
	}
	for i := range f.Hops {
		f.Hops[i].finishDecisions()
	}
}

// PartiallyAllowed reports a denied multihop flow with a proven permitted subset.
func (f Flow) PartiallyAllowed() bool {
	return f.Status == FlowNeedChange && f.PartialPermit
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
		if f.PartialPermit {
			return query.VerdictPartial
		}
		return query.VerdictDenied
	}
	return query.VerdictIndeterminate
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
