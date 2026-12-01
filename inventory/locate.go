package inventory

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// Part is the piece of a request one cluster evaluates, with the zones its
// protected networks declare.
type Part struct {
	Src, Dst   traffic.AddressSet
	DstDomains []string
	// Service is the service of the part when an earlier firewall's NAT
	// changed it; empty means the request's.
	Service  traffic.ServiceSet
	FromZone string
	ToZone   string
}

func (p Part) space(service traffic.ServiceSet) traffic.Space {
	if !p.Service.IsEmpty() {
		service = p.Service
	}
	return traffic.Space{Src: p.Src, Dst: p.Dst, Service: service}
}

func (p Part) withSpace(s traffic.Space) Part {
	p.Src, p.Dst, p.Service = s.Src, s.Dst, s.Service
	return p
}

func (p Part) request(r query.Request) query.Request {
	r.Src, r.Dst, r.DstDomains = p.Src, p.Dst, p.DstDomains
	r.FromZone, r.ToZone = cmp.Or(p.FromZone, r.FromZone), cmp.Or(p.ToZone, r.ToZone)
	if !p.Service.IsEmpty() {
		r.Service = p.Service
	}
	if domain := p.domain(); domain != "" {
		return r.ForDestinationDomain(domain, p.Dst)
	}
	return r
}

// Crossing is one cluster a request crosses.
type Crossing struct {
	Cluster string
	// Firewall is the member evaluated; Members lists the whole cluster,
	// and Devices names them to operators, the evaluated one first.
	Firewall string
	Members  []string
	Devices  []Device
	// Seq is the place of the crossing on the traffic's way, from 1.
	Seq int
	// Upstream lists the earlier firewalls whose NAT this crossing
	// receives traffic from, translated.
	Upstream  []Upstream
	Ownership Ownership
	// Basis says which ends of the request the cluster owns, and why.
	Basis []Basis
	// Parts are the parts assigned to the cluster; Crossed are those whose
	// traffic goes through the firewall, the only ones a design changes.
	Parts    []Part
	Crossed  []Part
	Paths    []query.Path
	Src, Dst traffic.AddressSet
	// Unrouted is the destination part the firewall has no route for.
	Unrouted traffic.AddressSet
	// Incomplete reports that a budget cut the evaluation short: the
	// verdict covers only part of the traffic and is indeterminate.
	Incomplete bool
	// ZonesNeeded reports layer-2 zones that routing cannot locate;
	// Unplaced that routing placed none of the traffic (otherwise it was
	// routed at layer 3 and a bridge only may carry it).
	ZonesNeeded bool
	Unplaced    bool
	// ZoneGaps holds the parts whose bridge traversal cannot be settled.
	ZoneGaps []ZoneGap
	// ZoneConflicts are request addresses an inventory zone binding places
	// in one zone while the firewall's routing sends them through another.
	// Conflicting packets are excluded from Crossed and from design.
	ZoneConflicts []ZoneConflict
	// Inside are the parts that stay behind one interface.
	Inside  []Inside
	Verdict query.Verdict
}

// ZoneConflict is request traffic whose inventory zone binding disagrees
// with the firewall's routing on one end.
type ZoneConflict struct {
	Domain string
	// Source is true for the source end, false for the destination.
	Source        bool
	Space         traffic.Space
	VirtualRouter string
	BoundZone     string // the zone the inventory binds the addresses to
	RouteZone     string // the zone of the interface routing chooses
	Interface     string
}

// ZoneGap is traffic whose path through a bridging cluster needs zone evidence.
type ZoneGap struct {
	Domain  string        `json:"domain,omitempty"`
	Cluster string        `json:"cluster"`
	Traffic traffic.Space `json:"traffic"`
}

// DomainTarget is a requested name and the DNS answers supplied for routing.
type DomainTarget struct {
	Name      string
	Addresses traffic.AddressSet
}

// DomainGap identifies the sources for which a named destination has no
// crossing. Addresses limits the gap to particular DNS answers when known.
type DomainGap struct {
	Src         traffic.AddressSet `json:"src"`
	Domain      string             `json:"domain"`
	Addresses   traffic.AddressSet `json:"addresses,omitzero"`
	Service     traffic.ServiceSet `json:"service"`
	Application string             `json:"application,omitempty"`
}

// Excluded is the traffic no firewall of the inventory owns on either end.
type Excluded struct {
	Src, Dst traffic.AddressSet
}

// Trace is the evaluation of a request across the inventory.
type Trace struct {
	Crossings []Crossing
	Excluded  Excluded
	// Domains keeps the named destinations separately from address selectors.
	Domains          []DomainTarget
	UnlocatedDomains []DomainGap
	// Ambiguous lists address ranges several clusters claim equally; all of
	// them are evaluated.
	Ambiguous []string
	// ZonesNeeded lists clusters with layer-2 zones that the request did
	// not name zones for: traffic bridged through them is not located.
	ZonesNeeded []string
	ZoneGaps    []ZoneGap
	// BridgeAssumed lists clusters that routed the request at layer 3 but
	// also bridge, without zone bindings: the trace takes the request not
	// to cross their bridges, a premise (ADR 0020). Strict requests list
	// them under ZonesNeeded instead.
	BridgeAssumed []string
	// Inside lists parts whose ends are both behind one interface of a
	// cluster: the traffic does not cross it.
	Inside []Inside
	// Verdict is allowed only when every crossing allows its part.
	Verdict query.Verdict
}

// Locate finds the clusters req crosses and evaluates each on its part:
// they are then chained (followNAT, sequence): a firewall whose NAT
// rewrites the traffic hands the translated packet to the next one.
//
//   - the owners of the sources and of the destinations, declared protected
//     networks first, longest prefix across the inventory, then routing;
//   - transit clusters reached by route next hops from the source owners;
//   - traffic with neither end owned is excluded and reported.
func (inv *Inventory) Locate(req query.Request) (Trace, error) {
	var t Trace
	for _, name := range req.DstDomains {
		t.Domains = append(t.Domains, DomainTarget{Name: name, Addresses: req.DomainAddresses(name)})
	}
	work, err := inv.assign(req, &t)
	if err != nil {
		return Trace{}, err
	}
	for _, cluster := range sortedKeys(work) {
		c, err := inv.evaluate(cluster, work[cluster], req)
		if err != nil {
			return Trace{}, err
		}
		t.Inside = append(t.Inside, c.Inside...)
		if len(c.Paths) == 0 && !c.Incomplete && len(c.ZoneConflicts) == 0 {
			t.recordZones(c, req.Strict)
			continue
		}
		t.Crossings = append(t.Crossings, c)
	}
	if err := inv.followNAT(&t, work, req); err != nil {
		return Trace{}, err
	}
	inv.sequence(&t, req.VirtualRouter)
	t.UnlocatedDomains = unlocatedDomains(req, t)
	outcomes := map[query.Verdict]bool{}
	for _, c := range t.Crossings {
		t.recordZones(c, req.Strict)
		outcomes[c.Verdict] = true
	}
	if len(t.ZonesNeeded) > 0 || len(t.UnlocatedDomains) > 0 {
		outcomes[query.VerdictIndeterminate] = true
	}
	t.Verdict = overall(outcomes)
	return t, nil
}

func (t *Trace) recordZones(c Crossing, strict bool) {
	if !c.ZonesNeeded {
		return
	}
	clusters := &t.BridgeAssumed
	if c.Unplaced || strict {
		clusters = &t.ZonesNeeded
		t.ZoneGaps = append(t.ZoneGaps, c.ZoneGaps...)
	}
	if !slices.Contains(*clusters, c.Cluster) {
		*clusters = append(*clusters, c.Cluster)
	}
}

// unlocatedDomains accounts for each name independently. An unresolved
// name has one symbolic destination. DNS answers have distinct routes and
// must each be located for every source.
func unlocatedDomains(req query.Request, t Trace) []DomainGap {
	var gaps []DomainGap
	applications := req.Applications
	if len(applications) == 0 {
		applications = []string{""}
	}
	for _, target := range t.Domains {
		for _, app := range applications {
			gaps = append(gaps, missingDomain(req, t, target, app)...)
		}
	}
	return gaps
}

func missingDomain(req query.Request, t Trace, target DomainTarget, app string) []DomainGap {
	dst := target.Addresses
	if dst.IsEmpty() {
		dst = traffic.AnyAddress()
	}
	left := traffic.NewRegion(traffic.Space{Src: req.Src, Dst: dst, Service: req.Service})
	for _, c := range t.Crossings {
		for _, p := range c.Paths {
			if p.Domain != target.Name || app != "" && p.Application != app {
				continue
			}
			packet := p.Original
			if target.Addresses.IsEmpty() {
				packet.Dst = dst // an unresolved name is one logical target
			}
			if app != "" && req.Service.IsAny() {
				packet.Service = req.Service // the application's own port definition
			}
			left = left.Subtract(packet)
		}
	}
	for _, in := range t.Inside {
		if in.Domain == target.Name {
			left = left.Subtract(traffic.Space{Src: in.Src, Dst: in.Dst, Service: req.Service})
		}
	}
	var gaps []DomainGap
	for _, s := range left.Spaces() {
		gaps = append(gaps, DomainGap{Src: s.Src, Domain: target.Name, Addresses: s.Dst.Intersect(target.Addresses), Service: s.Service, Application: app})
	}
	return gaps
}

// assignment is the work of one cluster.
type assignment struct {
	ownership Ownership
	parts     []Part
	basis     []Basis
}

// Basis says why a request reaches a cluster: an end of it falls in
// networks the cluster owns.
type Basis struct {
	// Source is true for the source end, false for the destination.
	Source bool
	// VirtualRouter is the routing context the request was located in;
	// empty means the firewall's default.
	VirtualRouter string
	Addresses     traffic.AddressSet
	Zone          string
	// Networks are the owned networks the addresses fall in.
	Networks  []string
	Ownership Ownership
}

// basisOf is the basis an owned end gives its cluster.
func basisOf(o owned, source bool, vr string) Basis {
	return Basis{Source: source, VirtualRouter: vr, Addresses: o.set, Zone: o.zone, Networks: o.networks, Ownership: o.ownership}
}

// works holds each cluster's assignment.
type works map[string]*assignment

// add assigns a part to a cluster, keeping its strongest ownership and
// merging the bases by end and zone.
func (w works) add(cluster string, o Ownership, p Part, basis ...Basis) {
	a := w[cluster]
	if a == nil {
		a = &assignment{ownership: o}
		w[cluster] = a
	}
	a.ownership = min(a.ownership, o)
	a.parts = append(a.parts, p)
	for _, b := range basis {
		i := slices.IndexFunc(a.basis, func(x Basis) bool { return x.Source == b.Source && x.Zone == b.Zone && x.Ownership == b.Ownership })
		if i < 0 {
			a.basis = append(a.basis, b)
			continue
		}
		a.basis[i].Addresses = a.basis[i].Addresses.Union(b.Addresses)
		for _, n := range b.Networks {
			if !slices.Contains(a.basis[i].Networks, n) {
				a.basis[i].Networks = append(a.basis[i].Networks, n)
			}
		}
	}
}

// assign splits req into parts per cluster.
func (inv *Inventory) assign(req query.Request, t *Trace) (map[string]*assignment, error) {
	srcParts, srcRest, amb1 := inv.owners(req.Src)
	t.Ambiguous = amb1
	dstParts := inv.destinations(req, t)
	if !srcRest.IsEmpty() {
		srcParts = append(srcParts, owned{set: srcRest})
	}
	work := works{}
	add := work.add
	for _, sp := range srcParts {
		for _, dp := range dstParts {
			p := Part{Src: sp.set, Dst: dp.set}
			if dp.domain != "" {
				p.DstDomains = []string{dp.domain}
			}
			if sp.cluster == "" && dp.cluster == "" {
				if only := inv.Clusters(); len(only) == 1 && req.FromZone != "" && req.ToZone != "" {
					zp := p
					zp.FromZone, zp.ToZone = req.FromZone, req.ToZone
					add(only[0], OwnershipZones, zp)
					continue
				}
				t.Excluded.Src, t.Excluded.Dst = t.Excluded.Src.Union(sp.set), t.Excluded.Dst.Union(dp.set)
				inv.bridgesMayCarry(t, p, req.Service)
				continue
			}
			inv.assignPair(sp, dp.owned, p, req.VirtualRouter, add)
		}
	}
	return work, nil
}

type destination struct {
	owned
	domain string
}

func (inv *Inventory) destinations(req query.Request, t *Trace) []destination {
	var out []destination
	add := func(addresses traffic.AddressSet, domain string) {
		parts, rest, amb := inv.owners(addresses)
		t.Ambiguous = append(t.Ambiguous, amb...)
		for _, p := range parts {
			out = append(out, destination{p, domain})
		}
		if !rest.IsEmpty() || domain != "" && addresses.IsEmpty() {
			out = append(out, destination{owned{set: rest}, domain})
		}
	}
	add(req.Dst, "")
	for _, target := range t.Domains {
		add(target.Addresses, target.Name)
	}
	return out
}

// assignPair assigns one source part and one destination part to the
// clusters that own them and to the transit clusters between. On each
// cluster an end's zone is the zone its addresses are bound to there,
// else the declared zone of its owner, else the firewall's routing
// decides; a layer-2 firewall without a binding for an end asks for one.
func (inv *Inventory) assignPair(sp, dp owned, p Part, vr string, add func(string, Ownership, Part, ...Basis)) {
	if sp.cluster != "" {
		from := ""
		if sp.ownership == OwnershipDeclared {
			from = sp.zone
		}
		if dp.cluster == sp.cluster && dp.ownership == OwnershipDeclared {
			q := p
			q.FromZone, q.ToZone = from, dp.zone
			add(sp.cluster, sp.ownership, q, basisOf(sp, true, vr), basisOf(dp, false, vr))
		} else {
			for _, z := range inv.zonesOf(sp.cluster, dp.set) {
				q := p
				q.Dst, q.FromZone, q.ToZone = z.set, from, z.zone
				add(sp.cluster, sp.ownership, q, basisOf(sp, true, vr))
			}
		}
		for _, transit := range inv.chain(sp.cluster, p, vr) {
			if transit == dp.cluster {
				continue
			}
			for _, zs := range inv.zonesOf(transit, p.Src) {
				for _, zd := range inv.zonesOf(transit, p.Dst) {
					q := p
					q.Src, q.Dst, q.FromZone, q.ToZone = zs.set, zd.set, zs.zone, zd.zone
					add(transit, OwnershipTransit, q)
				}
			}
		}
	}
	if dp.cluster != "" && dp.cluster != sp.cluster {
		to := ""
		if dp.ownership == OwnershipDeclared {
			to = dp.zone
		}
		for _, z := range inv.zonesOf(dp.cluster, sp.set) {
			q := p
			q.Src, q.FromZone, q.ToZone = z.set, z.zone, to
			add(dp.cluster, dp.ownership, q, basisOf(dp, false, vr))
		}
	}
}

// chain follows route next hops from a cluster toward the part's
// destinations and returns the clusters reached, in order.
func (inv *Inventory) chain(start string, p Part, vr string) []string {
	dst := p.Dst
	if dst.IsEmpty() {
		dst = traffic.NewAddressSet(netip.MustParsePrefix("0.0.0.0/0")) // domains leave by default
	}
	seen := map[string]bool{start: true}
	frontier := []string{start}
	var out []string
	for len(frontier) > 0 && len(out) < len(inv.members) {
		m := inv.primary(frontier[0])
		frontier = frontier[1:]
		for _, next := range inv.nextHops(m, dst, vr) {
			if !seen[next] {
				seen[next] = true
				out = append(out, next)
				frontier = append(frontier, next)
			}
		}
	}
	return out
}

// nextHops returns the clusters whose interface addresses are next hops of
// m's routes toward dst.
func (inv *Inventory) nextHops(m *member, dst traffic.AddressSet, vr string) []string {
	return sortedKeys(inv.routedPeers(m, dst, vr, ""))
}

// routedPeers gives each downstream cluster the destinations its physical
// gateway forwards. Multiple gateways may share the same outgoing interface.
func (inv *Inventory) routedPeers(m *member, dst traffic.AddressSet, vr, iface string) map[string]traffic.AddressSet {
	if _, ok := m.fw.RoutingTable(vr); !ok {
		vr = m.fw.Semantics().DefaultVirtualRouter
	}
	exits, _ := m.fw.Forward(vr, dst)
	peers := make(map[string]traffic.AddressSet)
	for _, e := range exits {
		if iface != "" && e.Interface != iface {
			continue
		}
		for _, next := range inv.byAddress[e.NextHop] {
			if next != m.cluster {
				peers[next] = peers[next].Union(e.Addresses)
			}
		}
	}
	return peers
}

// evaluate queries every part of one cluster on its primary member and
// keeps the paths that cross the firewall.
func (inv *Inventory) evaluate(cluster string, a *assignment, req query.Request) (Crossing, error) {
	m := inv.primary(cluster)
	c := Crossing{Cluster: cluster, Firewall: m.name, Members: inv.clusterMembers(cluster), Devices: inv.Devices(cluster), Ownership: a.ownership, Parts: a.parts, Basis: a.basis}
	for _, p := range a.parts {
		clean, conflicts, err := boundParts(m, p, req, a.ownership)
		if err != nil {
			return Crossing{}, fmt.Errorf("inventory: %s: %w", m.name, err)
		}
		c.ZoneConflicts = append(c.ZoneConflicts, conflicts...)
		for _, part := range clean {
			if err := c.evaluatePart(m, part, req); err != nil {
				return Crossing{}, fmt.Errorf("inventory: %s: %w", m.name, err)
			}
		}
	}
	c.Verdict = combine(c.Paths)
	switch {
	case c.Incomplete || len(c.ZoneConflicts) > 0 || c.ZonesNeeded && (c.Unplaced || req.Strict):
		c.Verdict = query.VerdictIndeterminate
	case !c.Unrouted.IsEmpty() && c.Verdict == query.VerdictAllowed:
		c.Verdict = query.VerdictPartial // the unrouted part is dropped
	case !c.Unrouted.IsEmpty() && c.Verdict == query.VerdictUnset:
		c.Verdict = query.VerdictDenied
	}
	return c, nil
}

func (p Part) domain() string {
	if len(p.DstDomains) == 1 {
		return p.DstDomains[0]
	}
	return ""
}

func (p Part) zoneGap(cluster string, service traffic.ServiceSet) ZoneGap {
	space := p.space(service)
	domain := p.domain()
	if domain != "" && space.Dst.IsEmpty() {
		space.Dst = traffic.AnyAddress()
	}
	return ZoneGap{Domain: domain, Cluster: cluster, Traffic: space}
}

func (c *Crossing) evaluatePart(m *member, p Part, req query.Request) error {
	if p.FromZone != "" && p.FromZone == p.ToZone && m.fw.ZoneInterfaceCount(p.FromZone) == 1 {
		c.Inside = append(c.Inside, Inside{Cluster: c.Cluster, Zone: p.FromZone, Domain: p.domain(), Src: p.Src, Dst: p.Dst})
		return nil
	}
	r := p.request(req)
	if halfBridged(m.fw, r.FromZone, r.ToZone) {
		c.ZonesNeeded, c.Unplaced = true, true
		c.ZoneGaps = append(c.ZoneGaps, p.zoneGap(c.Cluster, r.Service))
		return nil
	}
	res, err := m.engine.Query(r)
	if err != nil {
		return err
	}
	c.Incomplete = c.Incomplete || res.Incomplete
	c.ZonesNeeded = c.ZonesNeeded || res.ZonesNeeded
	c.Unplaced = c.Unplaced || res.Unplaced
	needsZone := res.ZonesNeeded && (res.Unplaced || r.Strict)
	if needsZone {
		c.ZoneGaps = append(c.ZoneGaps, p.zoneGap(c.Cluster, r.Service))
	}
	before := len(c.Paths)
	for _, path := range res.Paths {
		if crossesFirewall(path, Part{FromZone: r.FromZone, ToZone: r.ToZone}) {
			c.Paths = append(c.Paths, path)
			c.Src, c.Dst = c.Src.Union(path.Original.Src), c.Dst.Union(path.Original.Dst)
		}
	}
	if len(c.Paths) > before && !needsZone && !res.Incomplete {
		c.Crossed = append(c.Crossed, p)
		c.Unrouted = c.Unrouted.Union(res.Unrouted)
	}
	return nil
}

// crossesFirewall reports whether a path goes through the firewall: it
// enters and leaves through different interfaces, or its zones were
// declared.
func crossesFirewall(p query.Path, part Part) bool {
	if part.FromZone != "" || part.ToZone != "" {
		return true
	}
	return p.Ingress != "" && p.Egress != "" && p.Ingress != p.Egress
}

// Plan designs, per crossed cluster and part, the change that permits the
// part of intent crossing it.
func (inv *Inventory) Plan(intent design.Intent) ([]ClusterPlan, error) {
	t, err := inv.Locate(intent.Request(time.Time{}))
	if err != nil {
		return nil, err
	}
	return inv.PlanTrace(t, intent)
}

// PlanTrace is Plan on a trace Locate already computed for intent: only
// the parts that cross a firewall are designed, so traffic that stays
// behind one interface or is not routed through the firewall gets no rule.
func (inv *Inventory) PlanTrace(t Trace, intent design.Intent) ([]ClusterPlan, error) {
	var out []ClusterPlan
	for _, c := range t.Crossings {
		if len(c.Crossed) == 0 {
			continue
		}
		plan, err := inv.planCluster(inv.primary(c.Cluster), c.Crossed, intent)
		if err != nil {
			return nil, fmt.Errorf("inventory: %s: %w", c.Cluster, err)
		}
		out = append(out, ClusterPlan{Cluster: c.Cluster, Firewall: inv.primary(c.Cluster).name, Part: c.Crossed[0], Parts: c.Crossed, Plan: plan})
	}
	return out, nil
}

// planCluster designs every part crossing one cluster as one change: each
// part is designed on the configuration the parts before it leave, so the
// rules number on, objects are created once, and the firewall gets one set
// of commands.
func (inv *Inventory) planCluster(m *member, parts []Part, intent design.Intent) (*design.Plan, error) {
	planner, fw := m.planner, m.fw
	var plans []*design.Plan
	var intents []design.Intent
	for i, p := range parts {
		part := intent
		part.Src, part.Dst, part.DstDomains = p.Src, p.Dst, p.DstDomains
		if len(part.DstDomains) > 0 {
			// The DNS answer used for routing does not authorize an IP rule.
			part.Dst = traffic.AddressSet{}
		}
		if !p.Service.IsEmpty() {
			part.Service = p.Service
		}
		part.FromZone, part.ToZone = cmp.Or(p.FromZone, intent.FromZone), cmp.Or(p.ToZone, intent.ToZone)
		plan, err := planner.Plan(part)
		if err != nil {
			return nil, err
		}
		plans, intents = append(plans, plan), append(intents, part)
		if i == len(parts)-1 || len(plan.Changes) == 0 {
			continue
		}
		cfg := fw.Config()
		if err := design.Apply(cfg, plan.Changes); err != nil {
			return nil, err
		}
		if fw, err = firemon.Compile(cfg); err != nil {
			return nil, err
		}
		planner = design.New(fw, design.Options{Now: inv.now, Naming: m.naming, Capabilities: m.caps})
	}
	merged := design.Merge(plans...)
	if len(plans) < 2 {
		return merged, nil
	}
	// Merge leaves a plan of several parts unverified: the parts were each
	// proved on the configuration the parts before them leave, so the
	// combined changes are replayed from the firewall as it is now.
	for _, p := range plans {
		if !p.Verified {
			merged.VerifyError = cmp.Or(p.VerifyError, "part not verified")
			return merged, nil
		}
	}
	_ = design.VerifyParts(m.fw, merged, intents, inv.now()) // records the outcome in the plan
	return merged, nil
}

// ClusterPlan is the change on one cluster for every part of the request
// crossing it.
type ClusterPlan struct {
	Cluster  string
	Firewall string
	// Part is the first part; Parts are all of them.
	Part  Part
	Parts []Part
	Plan  *design.Plan
}

func combine(paths []query.Path) query.Verdict {
	outcomes := map[query.Verdict]bool{}
	for _, p := range paths {
		outcomes[p.Verdict] = true
	}
	return overall(outcomes)
}

func overall(v map[query.Verdict]bool) query.Verdict {
	switch {
	case len(v) == 0:
		return query.VerdictUnset
	case v[query.VerdictIndeterminate]:
		return query.VerdictIndeterminate
	case len(v) == 1 && v[query.VerdictAllowed]:
		return query.VerdictAllowed
	case len(v) == 1 && v[query.VerdictDenied]:
		return query.VerdictDenied
	default:
		return query.VerdictPartial
	}
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, cmp.Compare)
	return keys
}

// bridgesMayCarry notes the clusters with layer-2 interfaces: excluded
// traffic may still cross them, bridged rather than routed.
func (inv *Inventory) bridgesMayCarry(t *Trace, p Part, service traffic.ServiceSet) {
	for _, m := range inv.members {
		if m.fw.Bridges() && !inv.declared(m.cluster) && inv.primary(m.cluster).name == m.name {
			t.recordZones(Crossing{Cluster: m.cluster, ZonesNeeded: true, Unplaced: true, ZoneGaps: []ZoneGap{p.zoneGap(m.cluster, service)}}, false)
		}
	}
}

// Inside is traffic both of whose ends are behind one interface of a
// cluster's zone.
type Inside struct {
	Cluster  string
	Domain   string
	Zone     string
	Src, Dst traffic.AddressSet
}

// declared reports whether a cluster declares protected networks, which
// locate it without routing.
func (inv *Inventory) declared(cluster string) bool {
	return slices.ContainsFunc(inv.claims, func(c claim) bool { return c.cluster == cluster && c.ownership == OwnershipDeclared })
}

// halfBridged reports a part with one end in a layer-2 zone and the other
// end's zone unknown.
func halfBridged(fw *firemon.Firewall, from, to string) bool {
	if (from == "") == (to == "") {
		return false
	}
	z, ok := fw.Zone(cmp.Or(from, to))
	return ok && z.Mode == firemon.ZoneModeLayer2
}
