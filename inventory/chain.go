package inventory

import (
	"cmp"
	"iter"
	"maps"
	"net/netip"
	"slices"

	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// Upstream records that a crossing evaluates traffic as an earlier
// firewall's NAT leaves it: the operator's flow (Original) arrives as
// Translated.
type Upstream struct {
	query.Translation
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
}

type transferKey struct {
	to           arrivalKey
	from, before string
	mapped       bool
}

type pathWalk struct {
	inv     *Inventory
	trace   *Trace
	work    works
	req     query.Request
	parents map[string][]string
	handed  map[transferKey]bool
	active  map[arrivalKey]bool
	visits  int
	issue   string
}

// followPaths starts from each owner and continues only with the packets
// and physical ingress just reached, including an egress selected by PBR.
func (inv *Inventory) followPaths(t *Trace, work works, req query.Request) error {
	if len(t.Crossings) == 0 {
		return nil
	}
	if len(inv.Clusters()) == 1 {
		t.Crossings[0].Seq = 1
		return nil
	}
	w := pathWalk{inv: inv, trace: t, work: work, req: req, parents: map[string][]string{},
		handed: map[transferKey]bool{}, active: map[arrivalKey]bool{}}
	// Each next-hop arrival can replace a destination owner's initial estimate.
	for i := range len(t.Crossings) {
		c := t.Crossings[i]
		if err := w.walk(c, gateway{}, "", traffic.Space{}, 0); err != nil {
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
	sequence(t, w.parents)
	return nil
}

func (w *pathWalk) walk(c Crossing, at gateway, domain string, packets traffic.Space, depth int) error {
	for transfer := range w.inv.transfers(c, at, domain, packets) {
		next, up := transfer.next, transfer.up
		w.visits++
		if depth >= maxChainHops || w.visits > maxChainTransfers {
			w.issue = "forwarding path budget exhausted"
			break
		}
		if transfer.ambiguous {
			w.issue = "multiple receiving interfaces own the next hop from " + c.Cluster
			break
		}
		key := arrivalKey{next, up.Domain, up.Translated.String()}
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
		if err := w.inv.handOff(w.trace, w.work, next, up, w.req, mapped); err != nil {
			return err
		}
		i := slices.IndexFunc(w.trace.Crossings, func(x Crossing) bool { return x.Cluster == next.cluster })
		if i < 0 {
			continue
		}
		w.active[key] = true
		if err := w.walk(w.trace.Crossings[i], next, up.Domain, up.Translated, depth+1); err != nil {
			return err
		}
		delete(w.active, key)
		if w.issue != "" {
			break
		}
	}
	return nil
}

type transfer struct {
	next      gateway
	up        Upstream
	ambiguous bool
}

// transfers partitions every path by translated and unchanged packets,
// then by its actual data-plane gateway. Endpoints connected to the
// egress are not gateways unless the route names them as the next hop.
func (inv *Inventory) transfers(c Crossing, at gateway, domain string, packets traffic.Space) iter.Seq[transfer] {
	return func(yield func(transfer) bool) {
		m := inv.primary(c.Cluster)
		for _, path := range c.Paths {
			if at.iface != "" && (path.Ingress != at.iface || path.VirtualRouter != at.vr || path.Domain != domain || !packets.Overlaps(path.Original)) {
				continue
			}
			for _, change := range outgoing(&path) {
				peers, ambiguous := inv.forwardingPeers(m, path, change.Translated.Dst)
				for _, next := range slices.SortedFunc(maps.Keys(peers), compareGateway) {
					part := change
					part.Translated.Dst = peers[next]
					part.Original = change.Before(part.Translated)
					if at.iface != "" {
						before := part.Original.Intersect(packets)
						if before.IsEmpty() {
							continue
						}
						part.Translated, part.Original = part.Forward(before), before
					}
					if !yield(transfer{next, Upstream{Cluster: c.Cluster, Domain: path.Domain, Translation: part}, ambiguous}) {
						return
					}
				}
			}
		}
	}
}

// outgoing includes the pieces a partial NAT rule leaves unchanged.
func outgoing(path *query.Path) []query.Translation {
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
	if p.PolicyRoute != "" {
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
func (inv *Inventory) handOff(t *Trace, work works, next gateway, up Upstream, req query.Request, mapped bool) error {
	cluster := next.cluster
	old := work[cluster]
	a := &assignment{ownership: OwnershipTransit}
	if old != nil {
		a.ownership, a.basis = old.ownership, slices.Clone(old.basis)
		for _, q := range old.parts {
			if q.IngressInterface != "" || q.domain() != up.Domain || !q.space(req.Service).Overlaps(up.Original) {
				a.parts = append(a.parts, q)
				continue
			}
			for _, left := range q.space(req.Service).Subtract(up.Original) {
				a.parts = append(a.parts, q.withSpace(left))
			}
		}
	}
	for _, zs := range inv.zonesOf(next.routingContext, up.Translated.Src) {
		for _, zd := range inv.zonesOf(next.routingContext, up.Translated.Dst) {
			p := Part{Src: zs.set, Dst: zd.set, Service: up.Translated.Service, FromZone: cmp.Or(zs.zone, next.zone), ToZone: zd.zone, VirtualRouter: next.vr, IngressInterface: next.iface}
			if up.Domain != "" {
				p.DstDomains = []string{up.Domain}
			}
			a.parts = append(a.parts, p)
		}
	}
	work[cluster] = a
	c, err := inv.evaluate(cluster, a, req)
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
	if len(c.Paths) > 0 || !c.Unrouted.IsEmpty() || len(c.ZoneConflicts) > 0 || c.Incomplete || c.ZonesNeeded {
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
