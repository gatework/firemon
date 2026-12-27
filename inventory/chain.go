package inventory

import (
	"cmp"
	"context"
	"iter"
	"maps"
	"net/netip"
	"slices"

	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// Upstream records that a crossing evaluates traffic as an earlier
// firewall's NAT leaves it: the operator's flow (Original) arrives as
// Translated. An empty translation withdraws an independent destination-owner
// estimate when the upstream NAT cannot establish the arriving packet.
type Upstream struct {
	query.Translation
	target  applicationTarget
	Cluster string
	Domain  string // requested name, empty for plain address targets
}

// Bound both the depth of one path and the total gateway transfers of a
// query. Distinct services and ECMP branches share the work budget.
const (
	maxChainHops      = 64
	maxChainTransfers = query.DefaultMaxPaths
)

type arrivalKey struct {
	gateway
	domain, packets string
	target          applicationTarget
}

type transferKey struct {
	to           arrivalKey
	from, before string
	mapped       bool
}

type pathWalk struct {
	inv     *Inventory
	trace   *Trace
	work    clusterAssignments
	req     query.Request
	parents map[string][]string
	handed  map[transferKey]bool
	active  map[arrivalKey]bool
	visits  int
	issue   string
}

// followPaths starts from each owner and continues only with the packets
// and physical ingress just reached, including an egress selected by PBR.
func (inv *Inventory) followPaths(ctx context.Context, t *Trace, work clusterAssignments, req query.Request) error {
	if len(t.Crossings) == 0 {
		return nil
	}
	if inv.solePolicyMember() != nil {
		t.Crossings[0].Seq = 1
		return nil
	}
	w := pathWalk{inv: inv, trace: t, work: work, req: req, parents: map[string][]string{},
		handed: map[transferKey]bool{}, active: map[arrivalKey]bool{}}
	// Each next-hop arrival can replace a destination owner's initial estimate.
	// Resolve the source owners before walking independent destination estimates.
	var sources, destinations []int
	for i, c := range t.Crossings {
		if slices.ContainsFunc(c.Basis, func(b Basis) bool { return b.Source }) {
			sources = append(sources, i)
		} else {
			destinations = append(destinations, i)
		}
	}
	for _, i := range append(sources, destinations...) {
		c := t.Crossings[i]
		if err := w.walk(ctx, c, gateway{}, Upstream{}, nil); err != nil {
			return err
		}
		if w.issue != "" {
			// A partial fleet trace cannot authorize a fleet-wide change.
			for i := range t.Crossings {
				c := &t.Crossings[i]
				c.ForwardingIssue, c.Incomplete, c.Verdict = w.issue, true, query.VerdictIndeterminate
				c.Crossed = nil
			}
			break
		}
	}
	t.Crossings = slices.DeleteFunc(t.Crossings, func(c Crossing) bool {
		return len(c.Paths) == 0 && len(c.Crossed) == 0 && len(c.ZoneConflicts) == 0 && c.CoverageGap == nil && !c.Incomplete && !c.ZonesNeeded && c.Unrouted.IsEmpty()
	})
	sequence(t, w.parents)
	return nil
}

func (w *pathWalk) walk(ctx context.Context, c Crossing, at gateway, arrival Upstream, chain []query.Translation) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := w.withdrawEstimates(ctx, c, at, arrival.Domain, arrival.Translated, chain); err != nil {
		return err
	}
	for transfer := range w.inv.transfers(c, at, arrival) {
		next, up := transfer.next, transfer.up
		w.visits++
		if len(chain) >= maxChainHops || w.visits > maxChainTransfers || !query.TakeWork(ctx, 1) {
			w.issue = "forwarding path budget exhausted"
			break
		}
		if transfer.ambiguous {
			w.issue = "multiple receiving interfaces own the next hop from " + c.Cluster
			break
		}
		key := arrivalKey{next, up.Domain, up.Translated.String(), up.target}
		if w.active[key] {
			w.issue = "forwarding loop at " + next.cluster + "/" + next.iface
			break
		}
		mapped := len(c.Upstream) != 0 || !up.Original.Equal(up.Translated)
		edge := transferKey{key, c.Cluster, up.Original.String(), mapped}
		if w.handed[edge] {
			continue
		}
		w.handed[edge] = true
		if !slices.Contains(w.parents[next.cluster], c.Cluster) {
			w.parents[next.cluster] = append(w.parents[next.cluster], c.Cluster)
		}
		if err := w.inv.handOff(ctx, w.trace, w.work, next, up, w.req, mapped); err != nil {
			return err
		}
		i := slices.IndexFunc(w.trace.Crossings, func(x Crossing) bool { return x.Cluster == next.cluster })
		if i < 0 {
			continue
		}
		w.active[key] = true
		if err := w.walk(ctx, w.trace.Crossings[i], next, up, append(chain, up.Translation)); err != nil {
			return err
		}
		delete(w.active, key)
		if w.issue != "" {
			break
		}
	}
	return nil
}

// withdrawEstimates removes an original-tuple destination-owner guess when
// the source owner's path (or a traced arrival) cannot establish its NAT.
// Known arrivals on physical interfaces remain independently reviewable.
func (w *pathWalk) withdrawEstimates(ctx context.Context, c Crossing, at gateway, domain string, packets traffic.Space, chain []query.Translation) error {
	for p := range blockedPaths(c) {
		local := p.Original
		if at.iface == "" {
			local.Src = local.Src.Intersect(sourceAddresses(c.Basis))
		} else {
			if p.Ingress != at.iface || p.VirtualRouter != at.vr || p.Domain != domain {
				continue
			}
			local = local.Intersect(packets)
		}
		if local.IsEmpty() {
			continue
		}
		original := local
		for _, tr := range slices.Backward(chain) {
			original = tr.Before(original)
		}
		if original.IsEmpty() {
			continue
		}
		for i := range w.trace.Crossings {
			peer := &w.trace.Crossings[i]
			if peer.Cluster == c.Cluster {
				continue
			}
			// This peer may own sources for a different part of the same ticket.
			guess := original
			guess.Src = guess.Src.Subtract(sourceAddresses(peer.Basis))
			if guess.IsEmpty() {
				continue
			}
			a := w.work[peer.Cluster]
			parts, changed := withoutEstimate(a.parts, p.Domain, guess, w.req.Service, "")
			if !changed {
				continue
			}
			a.parts = parts
			updated, err := w.inv.evaluate(ctx, peer.Cluster, a, w.req)
			if err != nil {
				return err
			}
			updated.Upstream = peer.Upstream
			updated.Upstream = append(updated.Upstream, Upstream{Cluster: c.Cluster, Domain: p.Domain, Original: local})
			*peer = updated
		}
	}
	return nil
}

// blockedPaths returns arrivals for which an independent destination
// estimate cannot prove a crossing. A possible discard never suppresses a
// real forwarding branch. Applications may share the same service.
func blockedPaths(c Crossing) iter.Seq[query.Path] {
	return func(yield func(query.Path) bool) {
		for _, p := range c.Paths {
			if len(p.NATUncertain) > 0 && !yield(p) {
				return
			}
		}
		for _, d := range c.Discarded {
			if slices.ContainsFunc(c.Paths, func(p query.Path) bool {
				return p.Domain == d.Domain && p.Original.Overlaps(d.Original)
			}) {
				continue
			}
			if !yield(query.Path{Original: d.Original, Domain: d.Domain, Ingress: d.Ingress, VirtualRouter: d.VirtualRouter}) {
				return
			}
		}
	}
}

func sourceAddresses(basis []Basis) traffic.AddressSet {
	var owned traffic.AddressSet
	for _, b := range basis {
		if b.Source {
			owned = owned.Union(b.Addresses)
		}
	}
	return owned
}

// withoutEstimate removes only the independent owner assignment. A proven
// next-hop arrival can have the same packet space on a different interface.
func withoutEstimate(parts []Part, domain string, guess traffic.Space, service traffic.ServiceSet, arrivalVR string) ([]Part, bool) {
	var out []Part
	changed := false
	for _, q := range parts {
		// A downstream arrival cannot settle source ownership. A destination
		// candidate needs an actual arrival in its own routing context.
		if b := q.unselectedOwner; b != nil && (b.Source || b.VirtualRouter != arrivalVR) {
			out = append(out, q)
			continue
		}
		s := q.space(service)
		if q.IngressInterface != "" || q.domain() != domain || !s.Overlaps(guess) {
			out = append(out, q)
			continue
		}
		changed = true
		for _, rest := range s.Subtract(guess) {
			out = append(out, q.withSpace(rest))
		}
	}
	return out, changed
}

type transfer struct {
	next      gateway
	up        Upstream
	ambiguous bool
}

// transfers partitions every path by translated and unchanged packets,
// then by its actual data-plane gateway. Endpoints connected to the
// egress are not gateways unless the route names them as the next hop.
func (inv *Inventory) transfers(c Crossing, at gateway, arrival Upstream) iter.Seq[transfer] {
	return func(yield func(transfer) bool) {
		m := inv.primary(c.Cluster)
		for _, path := range c.Paths {
			if at.iface != "" && (path.Ingress != at.iface || path.VirtualRouter != at.vr || path.Domain != arrival.Domain || pathTarget(&path) != arrival.target || !arrival.Translated.Overlaps(path.Original)) {
				continue
			}
			for _, change := range outgoing(&path) {
				peers, ambiguous := inv.forwardingPeers(m, path, change.Translated.Dst)
				for _, next := range slices.SortedFunc(maps.Keys(peers), compareGateway) {
					part := change
					part.Translated.Dst = peers[next]
					part.Original = change.Before(part.Translated)
					if at.iface != "" {
						before := part.Original.Intersect(arrival.Translated)
						if before.IsEmpty() {
							continue
						}
						part.Translated, part.Original = part.Forward(before), before
					}
					if !yield(transfer{next, Upstream{Cluster: c.Cluster, Domain: path.Domain, Translation: part, target: pathTarget(&path)}, ambiguous}) {
						return
					}
				}
			}
		}
	}
}

// outgoing includes the pieces a partial NAT rule leaves unchanged.
func outgoing(path *query.Path) []query.Translation {
	if len(path.NATUncertain) != 0 {
		return nil
	}
	changes := path.Translations()
	if len(changes) == 0 {
		return []query.Translation{{Original: path.Original, Translated: path.Original}}
	}
	unchanged := traffic.NewRegion(path.Original)
	for _, change := range changes {
		unchanged = unchanged.Subtract(change.Original)
	}
	for _, part := range unchanged.Spaces() {
		changes = append(changes, query.Translation{Original: part, Translated: part})
	}
	return changes
}

func compareGateway(a, b gateway) int {
	return cmp.Or(cmp.Compare(a.cluster, b.cluster), cmp.Compare(a.vr, b.vr), cmp.Compare(a.iface, b.iface))
}

func (inv *Inventory) forwardingPeers(m *member, p query.Path, dst traffic.AddressSet) (map[gateway]traffic.AddressSet, bool) {
	ambiguous := false
	peers := make(map[gateway]traffic.AddressSet)
	add := func(hop netip.Addr, addresses traffic.AddressSet) {
		count := 0
		for _, next := range inv.byAddress[hop] {
			if next.cluster != m.cluster {
				count++
				peers[next] = peers[next].Union(addresses)
			}
		}
		ambiguous = ambiguous || count > 1
	}
	// An equivalent branch may erase the rule label without changing
	// its gateway. DNAT can instead trigger a fresh routing-table lookup.
	if p.PolicyForwarded {
		add(p.PolicyNextHop, dst)
		return peers, ambiguous
	}
	if p.Egress == "" {
		return peers, ambiguous
	}
	exits, _ := m.fw.Forward(p.EgressVirtualRouter, dst)
	for _, exit := range exits {
		if exit.Interface == p.Egress {
			add(exit.NextHop, exit.Addresses)
		}
	}
	return peers, ambiguous
}

// handOff re-evaluates cluster with up's original traffic replaced by its
// translation.
func (inv *Inventory) handOff(ctx context.Context, t *Trace, work clusterAssignments, next gateway, up Upstream, req query.Request, mapped bool) error {
	cluster := next.cluster
	old := work[cluster]
	a := &assignment{ownership: OwnershipTransit}
	if old != nil {
		a.ownership, a.basis = old.ownership, slices.Clone(old.basis)
		a.parts, _ = withoutEstimate(old.parts, up.Domain, up.Original, req.Service, next.vr)
	}
	for _, zs := range inv.zonesOf(next.routingContext, up.Translated.Src) {
		for _, zd := range inv.zonesOf(next.routingContext, up.Translated.Dst) {
			p := Part{Src: zs.set, Dst: zd.set, Service: up.Translated.Service, FromZone: cmp.Or(zs.zone, next.zone), ToZone: zd.zone, VirtualRouter: next.vr, IngressInterface: next.iface}
			up.target.pin(&p)
			if up.Domain != "" {
				p.DstDomains = []string{up.Domain}
			}
			a.parts = append(a.parts, p)
		}
	}
	work[cluster] = a
	c, err := inv.evaluate(ctx, cluster, a, req)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(t.Crossings, func(x Crossing) bool { return x.Cluster == cluster })
	if i >= 0 {
		c.Upstream = t.Crossings[i].Upstream
		if mapped {
			c.Upstream = append(c.Upstream, up)
		}
		t.Crossings[i] = c
		return nil
	}
	if len(c.Paths) > 0 || !c.Unrouted.IsEmpty() || len(c.ZoneConflicts) > 0 || c.CoverageGap != nil || c.Incomplete || c.ZonesNeeded {
		if mapped {
			c.Upstream = []Upstream{up}
		}
		t.Crossings = append(t.Crossings, c)
	}
	return nil
}

// sequence numbers the crossings in the order traffic meets them: along
// route next hops, starting from the firewalls nothing in the trace hands
// traffic to (those owning the sources). Firewalls on a cycle or not
// connected keep their trace order after the others.
func sequence(t *Trace, parents map[string][]string) {
	n := len(t.Crossings)
	index := map[string]int{}
	for i, c := range t.Crossings {
		index[c.Cluster] = i
	}
	next := make([][]int, n)
	incoming := make([]int, n)
	for j, c := range t.Crossings {
		for _, parent := range parents[c.Cluster] {
			if i, ok := index[parent]; ok {
				next[i] = append(next[i], j)
				incoming[j]++
			}
		}
	}
	seq := 0
	done := make([]bool, n)
	var ready []int
	for i := range n {
		if incoming[i] == 0 {
			ready = append(ready, i)
		}
	}
	for len(ready) > 0 {
		i := ready[0]
		ready = ready[1:]
		done[i] = true
		seq++
		t.Crossings[i].Seq = seq
		for _, j := range next[i] {
			if incoming[j]--; incoming[j] == 0 {
				ready = append(ready, j)
			}
		}
	}
	for i := range n {
		if !done[i] {
			seq++
			t.Crossings[i].Seq = seq
		}
	}
}
