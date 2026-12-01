package inventory

import (
	"cmp"
	"iter"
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

// maxChainHops bounds the NAT hand-offs one trace follows.
const maxChainHops = 64

// followNAT hands translated traffic to the firewalls that receive it.
// A crossing whose NAT rewrites addresses or ports sends the packet, as it
// leaves, to the next firewall its routes reach. That firewall evaluates
// the translated packet instead of the original one, and a firewall the
// original addresses never reached joins the trace. Traffic without NAT
// is left as the per-firewall evaluation found it.
func (inv *Inventory) followNAT(t *Trace, work map[string]*assignment, req query.Request) error {
	handed := map[string]bool{}
	pending := make([]int, len(t.Crossings))
	for i := range pending {
		pending[i] = i
	}
	for len(pending) > 0 {
		c := t.Crossings[pending[0]]
		pending = pending[1:]
		for next, up := range inv.transfers(c, req.VirtualRouter) {
			key := c.Cluster + ">" + next + ":" + up.Domain + ":" + up.Original.String() + ">" + up.Translated.String()
			if handed[key] {
				continue
			}
			if len(handed) >= maxChainHops {
				// The downstream devices and their input packets are unknown.
				for i := range t.Crossings {
					t.Crossings[i].Incomplete, t.Crossings[i].Verdict = true, query.VerdictIndeterminate
					t.Crossings[i].Crossed = nil
				}
				return nil
			}
			handed[key] = true
			if err := inv.handOff(t, work, next, up, req); err != nil {
				return err
			}
			if i := slices.IndexFunc(t.Crossings, func(x Crossing) bool { return x.Cluster == next }); i >= 0 && !slices.Contains(pending, i) {
				pending = append(pending, i)
			}
		}
	}
	return nil
}

func (inv *Inventory) transfers(c Crossing, vr string) iter.Seq2[string, Upstream] {
	return func(yield func(string, Upstream) bool) {
		m := inv.primary(c.Cluster)
		for _, p := range c.Paths {
			for _, change := range p.Translations() {
				peers := inv.translationPeers(m, p, change.Translated.Dst, vr)
				for _, next := range sortedKeys(peers) {
					part := change
					part.Translated.Dst = peers[next]
					part.Original = change.Before(part.Translated)
					if !yield(next, Upstream{Cluster: c.Cluster, Domain: p.Domain, Translation: part}) {
						return
					}
				}
			}
		}
	}
}

func (inv *Inventory) translationPeers(m *member, p query.Path, dst traffic.AddressSet, vr string) map[string]traffic.AddressSet {
	if p.PolicyRoute == "" {
		return inv.routedPeers(m, dst, cmp.Or(p.EgressVirtualRouter, vr), p.Egress)
	}
	peers := make(map[string]traffic.AddressSet)
	for _, next := range inv.byAddress[p.PolicyNextHop] {
		if next != m.cluster {
			peers[next] = dst
		}
	}
	return peers
}

// handOff re-evaluates cluster with up's original traffic replaced by its
// translation.
func (inv *Inventory) handOff(t *Trace, work map[string]*assignment, cluster string, up Upstream, req query.Request) error {
	old := work[cluster]
	a := &assignment{ownership: OwnershipTransit}
	if old != nil {
		a.ownership, a.basis = old.ownership, slices.Clone(old.basis)
		for _, q := range old.parts {
			if q.domain() != up.Domain || !q.space(req.Service).Overlaps(up.Original) {
				a.parts = append(a.parts, q)
				continue
			}
			for _, left := range q.space(req.Service).Subtract(up.Original) {
				a.parts = append(a.parts, q.withSpace(left))
			}
		}
	}
	for _, zs := range inv.zonesOf(cluster, up.Translated.Src) {
		for _, zd := range inv.zonesOf(cluster, up.Translated.Dst) {
			p := Part{Src: zs.set, Dst: zd.set, Service: up.Translated.Service, FromZone: zs.zone, ToZone: zd.zone}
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
		c.Upstream = append(slices.Clone(t.Crossings[i].Upstream), up)
		t.Crossings[i] = c
		return nil
	}
	if len(c.Paths) > 0 || len(c.ZoneConflicts) > 0 || c.Incomplete {
		c.Upstream = []Upstream{up}
		t.Crossings = append(t.Crossings, c)
	}
	return nil
}

// sequence numbers the crossings in the order traffic meets them: along
// route next hops, starting from the firewalls nothing in the trace hands
// traffic to (those owning the sources). Firewalls on a cycle or not
// connected keep their trace order after the others.
func (inv *Inventory) sequence(t *Trace, vr string) {
	n := len(t.Crossings)
	index := map[string]int{}
	for i, c := range t.Crossings {
		index[c.Cluster] = i
	}
	next := make([][]int, n)
	incoming := make([]int, n)
	for i, c := range t.Crossings {
		dst := c.Dst
		for _, p := range c.Paths {
			dst = dst.Union(p.Translated.Dst)
		}
		for _, cl := range inv.nextHops(inv.primary(c.Cluster), dst, vr) {
			if j, ok := index[cl]; ok && j != i && !slices.Contains(next[i], j) {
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
