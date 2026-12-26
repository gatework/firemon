package inventory

import (
	"slices"

	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// Arrival keeps the chain that maps the requested packets to one member's
// input, so a second NAT can replace just its part of the original flow.
type Arrival struct {
	Space  traffic.Space
	chain  []query.Translation
	Via    string
	target applicationTarget
}

// ArrivalsFor maps one client target to its arrivals at every crossing.
func (t *Trace) ArrivalsFor(original traffic.Space, domain string) map[string][]Arrival {
	byCluster := make(map[string]Crossing, len(t.Crossings))
	for _, c := range t.Crossings {
		byCluster[c.Cluster] = c
	}
	cache := make(map[string][]Arrival, len(t.Crossings))
	var at func(string) []Arrival
	at = func(cluster string) []Arrival {
		if arrived, ok := cache[cluster]; ok {
			return arrived
		}
		cache[cluster] = []Arrival{{Space: original}} // bounds route cycles
		remaining := traffic.NewRegion(original)
		var arrived []Arrival
		for _, u := range byCluster[cluster].Upstream {
			if u.Domain != domain {
				continue
			}
			for _, parent := range at(u.Cluster) {
				if parent.target.name != "" && u.target != parent.target {
					continue
				}
				part := parent.Space.Intersect(u.Original)
				if part.IsEmpty() {
					continue
				}
				remaining = remaining.Subtract(parent.Client(part))
				if u.Translated.IsEmpty() {
					continue
				}
				arrived = append(arrived, Arrival{Space: u.Forward(part), Via: u.Cluster, target: u.target, chain: append(slices.Clip(parent.chain), u.Translation)})
			}
		}
		for _, s := range remaining.Spaces() {
			arrived = append(arrived, Arrival{Space: s})
		}
		cache[cluster] = arrived
		return arrived
	}
	for _, c := range t.Crossings {
		at(c.Cluster)
	}
	return cache
}

// Client projects locally observed packets back onto the original request.
func (a Arrival) Client(s traffic.Space) traffic.Space {
	s = s.Intersect(a.Space)
	for _, step := range slices.Backward(a.chain) {
		s = step.Before(s)
	}
	return s
}

// MatchesPath checks the application identity carried through a translation.
func (a Arrival) MatchesPath(path *query.Path) bool {
	return a.target.name == "" || a.target == pathTarget(path)
}

// Proves requires every possible translation to be covered. A pool's
// preimage can include clients whose other possible translation hits
// a different rule. Only attribute a client if all its possible translations
// on this arrival are covered by the observed decision.
func (a Arrival) Proves(client traffic.Space, path *query.Path, decided traffic.Region) bool {
	if !a.MatchesPath(path) {
		return false
	}
	forwarded := client
	for _, step := range a.chain {
		forwarded = step.Forward(forwarded)
	}
	return !forwarded.IsEmpty() && a.Space.ContainsSpace(forwarded) && path.Original.ContainsSpace(forwarded) && decided.ContainsSpace(path.PolicyPart(forwarded))
}

// CommonPermit reports whether some packets survive every denial in the
// trace. Compare in client coordinates to preserve service changes, DNAT
// and SNAT. An inferred application is a premise, never a separate request.
func (t *Trace) CommonPermit(original traffic.Space, domain string, arrivals map[string][]Arrival) bool {
	byApp := make(map[applicationTarget]*clientActions)
	for _, c := range t.Crossings {
		for _, a := range arrivals[c.Cluster] {
			for i := range c.Paths {
				p := &c.Paths[i]
				if p.Domain != domain || !a.Space.Overlaps(p.Original) || !a.MatchesPath(p) {
					continue
				}
				app := pathTarget(p)
				if byApp[app] == nil {
					byApp[app] = new(clientActions)
				}
				byApp[app].add(a, p, original)
			}
		}
	}
	for app, actions := range byApp {
		t.addDrops(actions, domain, app, arrivals, original.Service)
		for _, s := range actions.permitted {
			if !actions.denied.ContainsSpace(s) {
				return true
			}
		}
	}
	return false
}

func (t *Trace) addDrops(actions *clientActions, domain string, app applicationTarget, arrivals map[string][]Arrival, service traffic.ServiceSet) {
	for _, c := range t.Crossings {
		for _, drop := range c.Dropped {
			if drop.domain() != domain || len(drop.Applications) > 0 && drop.target() != app {
				continue
			}
			for _, a := range arrivals[c.Cluster] {
				if a.target.name == "" || a.target == app {
					actions.denied = actions.denied.Add(a.Client(drop.space(service)))
				}
			}
		}
	}
}

type clientActions struct {
	permitted []traffic.Space
	denied    traffic.Region
}

func (a *clientActions) add(arrival Arrival, p *query.Path, original traffic.Space) {
	for _, d := range p.Decisions {
		for _, s := range d.Space.Spaces() {
			client := arrival.Client(p.OriginalPart(s)).Intersect(original)
			if client.IsEmpty() {
				continue
			}
			if d.Outcome == query.OutcomePermit {
				a.permitted = append(a.permitted, client)
			} else {
				a.denied = a.denied.Add(client)
			}
		}
	}
}

func (t *Trace) permitsAny(req query.Request) bool {
	test := func(dst traffic.AddressSet, domain string) bool {
		s := traffic.Space{Src: req.Src, Dst: dst, Service: req.Service}
		return t.CommonPermit(s, domain, t.ArrivalsFor(s, domain))
	}
	if !req.Dst.IsEmpty() && test(req.Dst, "") {
		return true
	}
	for _, d := range t.Domains {
		dst := d.Addresses
		if dst.IsEmpty() {
			dst = traffic.AnyAddress()
		}
		if test(dst, d.Name) {
			return true
		}
	}
	return false
}
