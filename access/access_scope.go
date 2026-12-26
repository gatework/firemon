package access

import (
	"iter"
	"slices"

	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// Scope identifies a request slice in client coordinates. Its address
// and service selectors form one Cartesian product. Multiple scopes are a union.
type Scope struct {
	ReviewIssue

	Src                 string   `json:"src"`
	Dst                 string   `json:"dst"`
	Service             string   `json:"service"`
	ExcludeSameEndpoint bool     `json:"exclude_same_endpoint,omitempty"`
	Domain              string   `json:"domain,omitempty"`
	FromZone            string   `json:"from_zone,omitempty"`
	ToZone              string   `json:"to_zone,omitempty"`
	VirtualRouter       string   `json:"virtual_router,omitempty"`
	IngressInterface    string   `json:"ingress_interface,omitempty"`
	Applications        []string `json:"applications,omitempty"`
	Users               []string `json:"users,omitempty"`
	URLCategories       []string `json:"url_categories,omitempty"`
}

// ClientScopeCuts yields the client-coordinate boundaries of observed policy
// decisions and forwarding evidence. Each resulting request is located afresh.
func ClientScopeCuts(t inventory.Trace, request traffic.Space, domain string) iter.Seq[traffic.Space] {
	return func(yield func(traffic.Space) bool) {
		for s := range placementCuts(t, request, domain) {
			if !yield(s) {
				return
			}
		}
		arrivals := t.ArrivalsFor(request, domain)
		for _, c := range t.Crossings {
			for s := range localCuts(c, request, domain) {
				if !yieldArrivals(arrivals[c.Cluster], s, yield) {
					return
				}
			}
		}
	}
}

func yieldArrivals(arrivals []inventory.Arrival, s traffic.Space, yield func(traffic.Space) bool) bool {
	for _, a := range arrivals {
		if c := a.Client(s); !c.IsEmpty() && !yield(c) {
			return false
		}
	}
	return true
}

func placementCuts(t inventory.Trace, request traffic.Space, domain string) iter.Seq[traffic.Space] {
	return func(yield func(traffic.Space) bool) {
		for _, g := range t.ZoneGaps {
			if g.Domain == domain && !yield(g.Traffic) {
				return
			}
		}
		for _, g := range t.UnlocatedDomains {
			dst := g.Addresses
			if dst.IsEmpty() {
				dst = request.Dst
			}
			if g.Domain == domain && !yield(traffic.Space{Src: g.Src, Dst: dst, Service: g.Service}) {
				return
			}
		}
		for _, in := range t.Inside {
			if in.Domain == domain && !yield(in.Traffic(request.Service)) {
				return
			}
		}
	}
}

func localCuts(c inventory.Crossing, req traffic.Space, domain string) iter.Seq[traffic.Space] {
	return func(yield func(traffic.Space) bool) {
		for _, part := range c.Parts {
			s := localPartSpace(part, req, domain)
			if s.IsEmpty() {
				continue
			}
			if !yield(s) {
				return
			}
			s.Dst = s.Dst.Intersect(c.Unrouted)
			if !s.IsEmpty() && !yield(s) {
				return
			}
		}
		for _, g := range c.ZoneConflicts {
			if g.Domain == domain && !yield(g.Space) {
				return
			}
		}
		for _, p := range c.Paths {
			if p.Domain == domain && !yieldDecisions(&p, yield) {
				return
			}
		}
	}
}

func localPartSpace(part inventory.Part, req traffic.Space, domain string) traffic.Space {
	if len(part.DstDomains) == 0 && domain != "" || len(part.DstDomains) > 0 && !slices.Contains(part.DstDomains, domain) {
		return traffic.Space{}
	}
	s := traffic.Space{Src: part.Src, Dst: part.Dst, Service: part.Service}
	if s.Service.IsEmpty() {
		s.Service = req.Service
	}
	if s.Dst.IsEmpty() && domain != "" {
		s.Dst = req.Dst
	}
	return s
}

func yieldDecisions(p *query.Path, yield func(traffic.Space) bool) bool {
	if !yield(p.Original) {
		return false
	}
	for _, d := range p.Decisions {
		for _, s := range d.Space.Spaces() {
			if !yield(p.OriginalPart(s)) {
				return false
			}
		}
	}
	return true
}

// MarkPendingFlows marks whole-ticket and paged rows that contain outstanding
// client packets. Each hop retains the original device decisions.
func MarkPendingFlows(r *Assessment, domain string, pending traffic.Space) {
	mark := func(items []Flow) {
		for i := range items {
			f := &items[i]
			if f.Domain == domain && f.Status != FlowUnlocated && f.InputIssue == "" && f.space.Overlaps(pending) {
				f.Status = FlowIndeterminate
			}
		}
	}
	mark(r.Flows)
	if r.FlowMatrix != nil {
		mark(r.FlowMatrix.Items)
	}
}

// ClientCoverage returns the packets without a crossing or a certified
// same-side placement, and the exact new rule matches on each device.
// Both are in client coordinates, including chains of static translations.
func ClientCoverage(t inventory.Trace, request traffic.Space, domain, application string, rules map[string][]PlannedRule) (traffic.Region, map[string]traffic.Region) {
	missing := traffic.NewRegion(request)
	changed := make(map[string]traffic.Region)
	for _, in := range t.Inside {
		if in.Domain == domain {
			missing = missing.Subtract(in.Traffic(request.Service))
		}
	}
	arrivals := t.ArrivalsFor(request, domain)
	for _, c := range t.Crossings {
		for _, p := range c.Paths {
			if p.Domain != domain || application != "" && p.Application != application {
				continue
			}
			for _, a := range arrivals[c.Cluster] {
				if !a.MatchesPath(&p) {
					continue
				}
				cover := a.Client(p.Original)
				if cover.IsEmpty() {
					continue
				}
				cover = clientSelector(cover, request, &p, application)
				missing = missing.Subtract(cover)
				changed[c.Cluster] = changedOn(a, changed[c.Cluster], &p, rules[c.Cluster], application)
			}
		}
	}
	return missing, changed
}

func clientSelector(cover, request traffic.Space, p *query.Path, application string) traffic.Space {
	if application != "" && request.Service.IsAny() {
		cover.Service = request.Service
	}
	if p.Domain != "" && !p.DomainResolved {
		cover.Dst = request.Dst
	}
	return cover
}

func changedOn(a inventory.Arrival, region traffic.Region, p *query.Path, rules []PlannedRule, app string) traffic.Region {
	if !p.AppInferred && len(p.AppFamily) == 1 {
		app = p.AppFamily[0]
	}
	for _, r := range rules {
		if !r.matchesZones(p.From, p.To) || app != "" && len(r.Rule.Applications) > 0 && !slices.Contains(r.Rule.Applications, app) {
			continue
		}
		for _, opened := range r.opens {
			if client := a.Client(p.OriginalPart(opened)); !client.IsEmpty() {
				region = region.Add(client)
			}
		}
	}
	return region
}

// OpensPath reports whether a new match admits any packet on this device path.
func (pr *PlannedRule) OpensPath(p query.Path) bool {
	return pr.matchesZones(p.From, p.To) && pr.OpensTraffic(traffic.NewRegion(p.Policy))
}

func (pr *PlannedRule) matchesZones(from, to string) bool {
	return (len(pr.Rule.From) == 0 || slices.Contains(pr.Rule.From, from)) && (len(pr.Rule.To) == 0 || slices.Contains(pr.Rule.To, to))
}
