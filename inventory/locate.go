package inventory

import (
	"cmp"
	"context"
	"errors"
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
	// Applications limits a combined design to the named applications independently proved for this part.
	Applications []string
	// Service is the service of the part when an earlier firewall's NAT
	// changed it; empty means the request's.
	Service                traffic.ServiceSet
	FromZone               string
	ToZone                 string
	VirtualRouter          string
	IngressInterface       string
	fromOtherVR, toOtherVR string
	unselectedOwner        *Basis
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
	if len(p.Applications) > 0 {
		r.Applications = p.Applications
	}
	r.VirtualRouter = cmp.Or(p.VirtualRouter, r.VirtualRouter)
	r.IngressInterface = cmp.Or(p.IngressInterface, r.IngressInterface)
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
	// Cluster is the inventory lookup key. ClusterID is empty on a standalone member.
	Cluster   string
	ClusterID string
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
	// Dropped are known arrivals with no forwarding path for any of their packets.
	Dropped []Part
	// ForwardingIssue describes an unresolved gateway, route loop or traversal limit.
	ForwardingIssue string
	CoverageGap     *CoverageGap
	// Incomplete reports that the evaluation stopped before completion: the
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
	Source             bool
	Space              traffic.Space
	VirtualRouter      string
	BoundZone          string // the zone the inventory binds the addresses to
	RouteZone          string // the zone of the interface routing chooses
	Interface          string
	OtherBoundZone     string // a second equal-rank binding for this traffic
	OtherVirtualRouter string // another equally authoritative ownership context
	UnknownZone        bool   // the supplied zone does not exist on this device
	UnselectedVR       bool   // only an unselected VR has evidence for this endpoint
}

// ZoneGap is traffic whose path through a bridging cluster needs zone evidence.
type ZoneGap struct {
	FromZone         string        `json:"from_zone,omitempty"`
	ToZone           string        `json:"to_zone,omitempty"`
	VirtualRouter    string        `json:"virtual_router,omitempty"`
	IngressInterface string        `json:"ingress_interface,omitempty"`
	Applications     []string      `json:"applications,omitempty"`
	Domain           string        `json:"domain,omitempty"`
	Cluster          string        `json:"cluster"`
	Traffic          traffic.Space `json:"traffic"`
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
	// CoverageGaps identifies member or cluster evidence missing from this assessment.
	CoverageGaps []CoverageGap `json:"coverage_gaps,omitempty"`
	Crossings    []Crossing
	Excluded     Excluded
	// Domains keeps the named destinations separately from address selectors.
	Domains          []DomainTarget
	UnlocatedDomains []DomainGap
	// SharedProtection lists request addresses explicitly protected by multiple clusters.
	SharedProtection []string
	// Ambiguous lists competing route-derived claims; all candidates are evaluated.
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

// EvaluationLimit identifies a request whose placement or forwarding work hit the limit.
const EvaluationLimit = "evaluation_limit"

var errEvaluationLimit = errors.New("inventory: evaluation limit reached")

// Limit placement work before building the source/destination cross product.
const maxPlacementParts = query.DefaultMaxPaths

// Locate finds the clusters req crosses and evaluates each on its part:
// each physical egress hands its traffic to the next managed gateway.
//
//   - the owners of the sources and of the destinations, declared protected
//     networks first, longest prefix across the inventory, then routing;
//   - transit clusters reached by route next hops from the source owners;
//   - traffic with neither end owned is excluded and reported.
func (inv *Inventory) Locate(req query.Request) (Trace, error) {
	return inv.LocateContext(context.Background(), req)
}

// LocateContext evaluates ownership and each forwarding hop with cancellation.
func (inv *Inventory) LocateContext(ctx context.Context, req query.Request) (Trace, error) {
	if err := ctx.Err(); err != nil {
		return Trace{}, err
	}
	ctx = query.WithWorkBudget(ctx, 0)
	if req.At.IsZero() {
		req.At = inv.now()
	}
	t := Trace{CoverageGaps: inv.CoverageGaps()}
	if req.VirtualRouter != "" && !slices.ContainsFunc(inv.policyMembers, func(m *member) bool {
		_, ok := m.fw.RoutingTable(req.VirtualRouter)
		return ok
	}) {
		return Trace{}, fmt.Errorf("inventory: unknown virtual router %q", req.VirtualRouter)
	}
	for _, name := range req.DstDomains {
		t.Domains = append(t.Domains, DomainTarget{Name: name, Addresses: req.DomainAddresses(name)})
	}
	work, err := inv.assign(ctx, req, &t)
	if errors.Is(err, errEvaluationLimit) {
		t.Verdict = query.VerdictIndeterminate
		t.CoverageGaps = append(t.CoverageGaps, CoverageGap{Reason: EvaluationLimit, Detail: err.Error()})
		return t, nil
	}
	if err != nil {
		return Trace{}, err
	}
	for _, cluster := range sortedKeys(work) {
		c, err := inv.evaluate(ctx, cluster, work[cluster], req)
		if err != nil {
			return Trace{}, err
		}
		t.Inside = append(t.Inside, c.Inside...)
		if len(c.Paths) == 0 && !c.Incomplete && c.CoverageGap == nil && len(c.ZoneConflicts) == 0 && c.Unrouted.IsEmpty() {
			t.recordZones(c, req.Strict)
			continue
		}
		t.Crossings = append(t.Crossings, c)
	}
	if err := inv.followPaths(ctx, &t, work, req); err != nil {
		return Trace{}, err
	}
	if query.WorkExhausted(ctx) {
		t.CoverageGaps = append(t.CoverageGaps, CoverageGap{Reason: EvaluationLimit, Detail: errEvaluationLimit.Error()})
	}
	t.UnlocatedDomains = unlocatedDomains(req, t)
	outcomes := map[query.Verdict]bool{}
	for _, c := range t.Crossings {
		t.recordZones(c, req.Strict)
		if c.CoverageGap != nil {
			t.CoverageGaps = append(t.CoverageGaps, *c.CoverageGap)
		}
		outcomes[c.Verdict] = true
	}
	if len(t.ZonesNeeded) > 0 || len(t.UnlocatedDomains) > 0 || len(t.CoverageGaps) > 0 {
		outcomes[query.VerdictIndeterminate] = true
	}
	t.Verdict = overall(outcomes)
	return t, ctx.Err()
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
func basisOf(o owned, source bool) Basis {
	return Basis{Source: source, VirtualRouter: o.vr, Addresses: o.set, Zone: o.zone, Networks: o.networks, Ownership: o.ownership}
}

// clusterAssignments holds each cluster's assignment.
type clusterAssignments map[string]*assignment

// add assigns a part to a cluster, keeping its strongest ownership and
// merging the bases by end and zone.
func (w clusterAssignments) add(cluster string, o Ownership, p Part, basis ...Basis) {
	a := w[cluster]
	if a == nil {
		a = &assignment{ownership: o}
		w[cluster] = a
	}
	a.ownership = min(a.ownership, o)
	a.parts = append(a.parts, p)
	for _, b := range basis {
		i := slices.IndexFunc(a.basis, func(x Basis) bool {
			return x.VirtualRouter == b.VirtualRouter && x.Source == b.Source && x.Zone == b.Zone && x.Ownership == b.Ownership
		})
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

// addUnselected records the exact packets needing a routing-context decision,
// alongside any independent policy evidence from the other endpoint.
func (w clusterAssignments) addUnselected(candidates []owned, p Part, source bool) {
	for _, o := range candidates {
		q := p
		if source {
			q.Src = o.set
		} else {
			q.Dst = o.set
		}
		b := basisOf(o, source)
		q.unselectedOwner = &b
		w.add(o.cluster, o.ownership, q)
	}
}

// assign splits req into parts per cluster.
func (inv *Inventory) assign(ctx context.Context, req query.Request, t *Trace) (map[string]*assignment, error) {
	work := clusterAssignments{}
	sources, err := inv.peerParts(ctx, req.Src)
	if err != nil {
		return nil, err
	}
	targets := slices.Clone(t.Domains)
	if !req.Dst.IsEmpty() {
		targets = append([]DomainTarget{{Addresses: req.Dst}}, targets...)
	}
	left := maxPlacementParts
	for _, target := range targets {
		destinations, err := inv.peerParts(ctx, target.Addresses)
		if err != nil {
			return nil, err
		}
		if len(destinations) > left/len(sources) || !query.TakeWork(ctx, len(destinations)*len(sources)) {
			return nil, errEvaluationLimit
		}
		left -= len(destinations) * len(sources)
		for _, src := range sources {
			for _, dst := range destinations {
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				if err := inv.assignEndpoints(ctx, req, t, work, src, dst, target.Name); err != nil {
					return nil, err
				}
			}
		}
	}
	return work, nil
}

// Split mixed selectors at peer boundaries before comparing ownership on either end.
// An unresolved name keeps its empty address set and cannot establish an IP exclusion.
func (inv *Inventory) peerParts(ctx context.Context, addresses traffic.AddressSet) ([]traffic.AddressSet, error) {
	parts := []traffic.AddressSet{addresses}
	for _, peers := range inv.peerSets {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		for i, part := range parts {
			if peers.Overlaps(part) && !peers.ContainsSet(part) {
				if len(parts) == maxPlacementParts || !query.TakeWork(ctx, 1) {
					return nil, errEvaluationLimit
				}
				parts[i] = part.Intersect(peers)
				parts = append(parts, part.Subtract(peers))
			}
		}
	}
	return parts, nil
}

func (inv *Inventory) assignEndpoints(ctx context.Context, req query.Request, t *Trace, work clusterAssignments, src, dst traffic.AddressSet, domain string) error {
	srcParts, srcRest := inv.owners(src, dst, req.VirtualRouter, t)
	if !srcRest.IsEmpty() {
		srcParts = append(srcParts, inv.unclaimed(srcRest, dst, req.VirtualRouter))
	}
	dstParts, dstRest := inv.owners(dst, src, req.VirtualRouter, t)
	if !dstRest.IsEmpty() || dst.IsEmpty() && domain != "" {
		dstParts = append(dstParts, inv.unclaimed(dstRest, src, req.VirtualRouter))
	}
	if len(srcParts) > 0 && (len(dstParts) > maxPlacementParts/len(srcParts) || !query.TakeWork(ctx, len(srcParts)*len(dstParts))) {
		return errEvaluationLimit
	}
	inv.assignOwnedEndpoints(req, t, work, srcParts, dstParts, domain)
	return nil
}

func (inv *Inventory) assignOwnedEndpoints(req query.Request, t *Trace, work clusterAssignments, srcParts, dstParts []owned, domain string) {
	add := work.add
	for _, sp := range srcParts {
		for _, dp := range dstParts {
			p := Part{Src: sp.set, Dst: dp.set}
			if domain != "" {
				p.DstDomains = []string{domain}
			}
			work.addUnselected(sp.unselected, p, true)
			work.addUnselected(dp.unselected, p, false)
			if sp.cluster == "" && dp.cluster == "" {
				// Only packets with neither an owner nor routing-context evidence
				// on either end can be excluded. A symbolic domain has no IP yet.
				p.Src, p.Dst = sp.withoutCandidates(), dp.withoutCandidates()
				if p.Src.IsEmpty() || !dp.set.IsEmpty() && p.Dst.IsEmpty() {
					continue
				}
				if only := inv.solePolicyMember(); only != nil && req.FromZone != "" && req.ToZone != "" {
					zp := p
					zp.FromZone, zp.ToZone = req.FromZone, req.ToZone
					add(only.cluster, OwnershipZones, zp)
					continue
				}
				if _, single := p.Src.Single(); single && domain == "" && p.Src.Equal(p.Dst) {
					continue
				}
				t.Excluded.Src, t.Excluded.Dst = t.Excluded.Src.Union(p.Src), t.Excluded.Dst.Union(p.Dst)
				inv.bridgesMayCarry(t, p, req.Service)
				continue
			}
			inv.assignPair(sp, dp, p, add)
		}
	}
}

// assignPair assigns one source part and one destination part to the
// clusters that own them and to the transit clusters between. On each
// cluster an end's zone is the zone its addresses are bound to there,
// else the declared zone of its owner, else the firewall's routing
// decides; a layer-2 firewall without a binding for an end asks for one.
func (inv *Inventory) assignPair(sp, dp owned, p Part, add func(string, Ownership, Part, ...Basis)) {
	if sp.cluster != "" {
		p.VirtualRouter, p.fromOtherVR = sp.vr, sp.otherVR
		from := ""
		if sp.ownership == OwnershipDeclared {
			from = sp.zone
		}
		if dp.cluster == sp.cluster && dp.vr == sp.vr && dp.ownership == OwnershipDeclared {
			q := p
			q.FromZone, q.ToZone, q.toOtherVR = from, dp.zone, dp.otherVR
			add(sp.cluster, sp.ownership, q, basisOf(sp, true), basisOf(dp, false))
		} else {
			for _, z := range inv.zonesOf(routingContext{sp.cluster, sp.vr}, dp.set) {
				q := p
				q.Dst, q.FromZone, q.ToZone = z.set, from, z.zone
				add(sp.cluster, sp.ownership, q, basisOf(sp, true))
			}
		}
	}
	if dp.cluster != "" && dp.cluster != sp.cluster {
		to := ""
		if dp.ownership == OwnershipDeclared {
			to = dp.zone
		}
		for _, z := range inv.zonesOf(routingContext{dp.cluster, dp.vr}, sp.set) {
			q := p
			q.VirtualRouter, q.fromOtherVR, q.toOtherVR = dp.vr, "", dp.otherVR
			q.Src, q.FromZone, q.ToZone = z.set, z.zone, to
			add(dp.cluster, dp.ownership, q, basisOf(dp, false))
		}
	}
}

// evaluate queries every part of one cluster on its primary member and
// keeps the paths that cross the firewall.
func (inv *Inventory) evaluate(ctx context.Context, cluster string, a *assignment, req query.Request) (Crossing, error) {
	m := inv.primary(cluster)
	c := Crossing{Cluster: cluster, ClusterID: m.clusterID, Firewall: m.name, Members: inv.clusterMembers(cluster), Devices: inv.Devices(cluster), Ownership: a.ownership, Parts: a.parts, Basis: a.basis}
	for _, p := range a.parts {
		if err := ctx.Err(); err != nil {
			return Crossing{}, err
		}
		if b := p.unselectedOwner; b != nil {
			c.ZoneConflicts = append(c.ZoneConflicts, ZoneConflict{Domain: p.domain(), Source: b.Source, Space: p.zoneGap(cluster, req.Service).Traffic,
				VirtualRouter: b.VirtualRouter, RouteZone: b.Zone, UnselectedVR: true})
			continue
		}
		clean, conflicts, err := inv.boundParts(ctx, m, p, req, a.ownership)
		if err != nil {
			return Crossing{}, fmt.Errorf("inventory: %s: %w", m.name, err)
		}
		c.ZoneConflicts = append(c.ZoneConflicts, conflicts...)
		for _, part := range clean {
			if err := c.evaluatePart(ctx, m, part, req); err != nil {
				return Crossing{}, fmt.Errorf("inventory: %s: %w", m.name, err)
			}
		}
	}
	c.Verdict = combine(c.Paths)
	switch {
	case c.Incomplete || c.CoverageGap != nil || len(c.ZoneConflicts) > 0 || c.ZonesNeeded && (c.Unplaced || req.Strict):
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
	return ZoneGap{Domain: domain, Cluster: cluster, Traffic: space, FromZone: p.FromZone, ToZone: p.ToZone, VirtualRouter: p.VirtualRouter, IngressInterface: p.IngressInterface, Applications: p.Applications}
}

func (c *Crossing) evaluatePart(ctx context.Context, m *member, p Part, req query.Request) error {
	if gaps := m.fw.EvaluationGaps(); len(gaps) > 0 {
		c.CoverageGap = &CoverageGap{ClusterID: c.ClusterID, Member: c.Firewall, VirtualSystem: m.fw.VirtualSystem(),
			Reason: IncompleteConfiguration, Detail: gaps[0].Reason, Evidence: m.evidence}
		return nil
	}
	r := p.request(req)
	zone, _ := m.fw.Zone(p.FromZone)
	if p.FromZone != "" && p.FromZone == p.ToZone && r.IngressInterface == "" &&
		req.FromZone == "" && req.ToZone == "" && zone.Mode == firemon.ZoneModeLayer2 &&
		m.fw.ZoneInterfaceCount(p.FromZone) == 1 && !p.Dst.IsEmpty() {
		c.Inside = append(c.Inside, Inside{Cluster: c.Cluster, Zone: p.FromZone, Domain: p.domain(), Src: p.Src, Dst: p.Dst})
		return nil
	}
	if halfBridged(m.fw, r.FromZone, r.ToZone) {
		c.ZonesNeeded, c.Unplaced = true, true
		c.ZoneGaps = append(c.ZoneGaps, p.zoneGap(c.Cluster, r.Service))
		return nil
	}
	res, err := m.engine.QueryContext(ctx, r)
	if err != nil {
		return err
	}
	// A directly located owner with no egress is just as decisive as a
	// downstream arrival without a route. Dropping that owner can leave
	// another firewall appearing to prove the whole path on its own.
	if !res.Unrouted.IsEmpty() && (p.IngressInterface != "" || !res.ZonesNeeded) {
		c.Unrouted = c.Unrouted.Union(res.Unrouted)
		if len(res.Paths) == 0 && !res.Incomplete && !res.Unplaced {
			c.Dropped = append(c.Dropped, p.withSpace(p.zoneGap(c.Cluster, r.Service).Traffic))
		}
	}
	c.Incomplete = c.Incomplete || res.Incomplete
	c.ZonesNeeded = c.ZonesNeeded || res.ZonesNeeded
	c.Unplaced = c.Unplaced || res.Unplaced
	needsZone := res.ZonesNeeded && (res.Unplaced || r.Strict)
	if needsZone {
		c.ZoneGaps = append(c.ZoneGaps, p.zoneGap(c.Cluster, r.Service))
	}
	var crossed []traffic.Space
	for _, path := range res.Paths {
		if crossesFirewall(path, req, r) {
			c.Paths = append(c.Paths, path)
			crossed = append(crossed, path.Original)
			c.Src, c.Dst = c.Src.Union(path.Original.Src), c.Dst.Union(path.Original.Dst)
		} else if onLink(m, p, path) {
			c.Inside = append(c.Inside, Inside{Cluster: c.Cluster, Zone: path.From, Domain: p.domain(),
				Src: path.Original.Src, Dst: path.Original.Dst, Service: path.Original.Service})
		}
	}
	if len(crossed) > 0 && !needsZone && !res.Incomplete {
		if p.domain() != "" || traffic.NewRegion(crossed...).ContainsSpace(r.Space()) {
			c.Crossed = append(c.Crossed, p)
		} else {
			for _, s := range traffic.NewRegion(crossed...).Spaces() {
				c.Crossed = append(c.Crossed, p.withSpace(s))
			}
		}
		c.Unrouted = c.Unrouted.Union(res.Unrouted)
	}
	return nil
}

func onLink(m *member, p Part, path query.Path) bool {
	if p.domain() != "" || p.FromZone == "" || p.FromZone != p.ToZone ||
		path.Ingress == "" || path.Ingress != path.Egress || path.RoutedEgress ||
		path.Incomplete || len(path.NATUncertain) > 0 || path.NATChanges() {
		return false
	}
	port, ok := m.fw.Interface(path.Ingress)
	return ok && slices.ContainsFunc(port.Addresses, func(prefix netip.Prefix) bool {
		connected := traffic.NewAddressSet(prefix)
		return connected.ContainsSet(path.Original.Src) && connected.ContainsSet(path.Original.Dst)
	})
}

// crossesFirewall reports forwarding evidence or an explicitly requested zone
// pair. An inventory binding alone can place two endpoints on the same side.
func crossesFirewall(p query.Path, req, placed query.Request) bool {
	if req.FromZone != "" && req.ToZone != "" || placed.IngressInterface != "" {
		return true
	}
	if (placed.FromZone != "" || placed.ToZone != "") && p.From != p.To && p.From != "" && p.To != "" {
		return true
	}
	if p.Ingress == "" || p.Egress == "" {
		return false
	}
	sourcePlaced := p.IngressPrefixLen > 0 || placed.FromZone != ""
	return p.Ingress != p.Egress || p.VirtualRouter != p.EgressVirtualRouter ||
		sourcePlaced && (p.PolicyRoute != "" || p.NATChanges() || len(p.NATUncertain) > 0 || p.RoutedEgress)
}

// Plan designs, per crossed cluster and part, the change that permits the
// part of intent crossing it.
func (inv *Inventory) Plan(intent design.Intent) ([]ClusterPlan, error) {
	return inv.PlanContext(context.Background(), intent)
}

// PlanContext locates the request and designs a change for each crossing.
func (inv *Inventory) PlanContext(ctx context.Context, intent design.Intent) ([]ClusterPlan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx = query.WithWorkBudget(ctx, 0)
	t, err := inv.LocateContext(ctx, intent.Request(time.Time{}))
	if err != nil {
		return nil, err
	}
	return inv.PlanTraceContext(ctx, t, intent)
}

// PlanTrace is Plan on a trace Locate already computed for intent: only
// the parts that cross a firewall are designed, so traffic that stays
// behind one interface or is not routed through the firewall gets no rule.
func (inv *Inventory) PlanTrace(t Trace, intent design.Intent) ([]ClusterPlan, error) {
	return inv.PlanTraceContext(context.Background(), t, intent)
}

// PlanTraceContext designs the located parts with cancellation between candidate proofs.
func (inv *Inventory) PlanTraceContext(ctx context.Context, t Trace, intent design.Intent) ([]ClusterPlan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx = query.WithWorkBudget(ctx, 0)
	var out []ClusterPlan
	for _, c := range t.Crossings {
		if len(c.Crossed) == 0 {
			continue
		}
		m := inv.primary(c.Cluster)
		if m == nil {
			return nil, fmt.Errorf("inventory: no evaluated member for cluster %q", c.Cluster)
		}
		plan, err := inv.planCluster(ctx, m, c.Crossed, intent)
		if err != nil {
			return nil, fmt.Errorf("inventory: %s: %w", c.Cluster, err)
		}
		out = append(out, ClusterPlan{Cluster: c.Cluster, Firewall: m.name, Part: c.Crossed[0], Parts: c.Crossed, Plan: plan})
	}
	if query.WorkExhausted(ctx) {
		for i := range out {
			out[i].Plan.Verified = false
			out[i].Plan.VerifyError = errEvaluationLimit.Error()
		}
	}
	return out, nil
}

// planCluster designs every part crossing one cluster as one change: each
// part is designed on the configuration the parts before it leave, so the
// rules number on, objects are created once, and the firewall gets one set
// of commands.
func (inv *Inventory) planCluster(ctx context.Context, m *member, parts []Part, intent design.Intent) (*design.Plan, error) {
	planner, fw := m.planner, m.fw
	var plans []*design.Plan
	var intents []design.Intent
	for i, p := range parts {
		if !query.TakeWork(ctx, 1) {
			return &design.Plan{Intent: intent, Status: design.StatusIndeterminate, VerifyError: errEvaluationLimit.Error()}, nil
		}
		part := intent
		if len(p.Applications) > 0 {
			part.Applications = p.Applications
		}
		part.Src, part.Dst, part.DstDomains = p.Src, p.Dst, p.DstDomains
		if len(part.DstDomains) > 0 {
			// The DNS answer used for routing does not authorize an IP rule.
			part.Dst = traffic.AddressSet{}
		}
		if !p.Service.IsEmpty() {
			part.Service = p.Service
		}
		part.FromZone, part.ToZone = cmp.Or(p.FromZone, intent.FromZone), cmp.Or(p.ToZone, intent.ToZone)
		part.VirtualRouter, part.IngressInterface = cmp.Or(p.VirtualRouter, intent.VirtualRouter), cmp.Or(p.IngressInterface, intent.IngressInterface)
		plan, err := planner.PlanContext(ctx, part)
		if err != nil {
			return nil, err
		}
		plans, intents = append(plans, plan), append(intents, part)
		if i == len(parts)-1 || len(plan.Changes) == 0 {
			continue
		}
		if fw, err = plan.ApplyTo(fw); err != nil {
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
	_ = design.VerifyPartsContext(ctx, m.fw, merged, intents, inv.now()) // records the outcome in the plan
	if err := ctx.Err(); err != nil {
		return nil, err
	}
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
	for _, m := range inv.policyMembers {
		if m.fw.Bridges() && !inv.declared(m.cluster) {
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
	Service  traffic.ServiceSet
}

// Traffic returns the part certified to stay on the same side.
func (i Inside) Traffic(fallback traffic.ServiceSet) traffic.Space {
	if !i.Service.IsEmpty() {
		fallback = i.Service
	}
	return traffic.Space{Src: i.Src, Dst: i.Dst, Service: fallback}
}

// declared reports whether a cluster declares protected networks, which
// locate it without routing.
func (inv *Inventory) declared(cluster string) bool {
	return inv.protectedClusters[cluster]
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
