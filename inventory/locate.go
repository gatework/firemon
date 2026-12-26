package inventory

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/gatework/firemon"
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
	// ApplicationMember identifies the one forwarded member of a requested group.
	ApplicationMember string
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
	if p.ApplicationMember != "" {
		r.Applications = []string{p.ApplicationMember}
	} else if len(p.Applications) > 0 {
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
	// Discarded retains policy route evidence, including conditional drops.
	Discarded []query.Discard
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
	FromZone          string        `json:"from_zone,omitempty"`
	ToZone            string        `json:"to_zone,omitempty"`
	VirtualRouter     string        `json:"virtual_router,omitempty"`
	IngressInterface  string        `json:"ingress_interface,omitempty"`
	Applications      []string      `json:"applications,omitempty"`
	ApplicationMember string        `json:"application_member,omitempty"`
	Domain            string        `json:"domain,omitempty"`
	Cluster           string        `json:"cluster"`
	Traffic           traffic.Space `json:"traffic"`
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
	placement *placement
	// At fixes the observation used to locate the packet and design the change.
	At time.Time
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
	t := Trace{At: req.At, CoverageGaps: inv.CoverageGaps()}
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
		inv.bindPlacement(&t, req)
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
	if t.Verdict == query.VerdictPartial && len(t.Crossings) > 1 && !t.permitsAny(req) {
		t.Verdict = query.VerdictDenied
	}
	inv.bindPlacement(&t, req)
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
		cover := func(domain, application string, packet traffic.Space) {
			if domain != target.Name || app != "" && application != app {
				return
			}
			if target.Addresses.IsEmpty() {
				packet.Dst = dst // an unresolved name is one logical target
			}
			if app != "" && req.Service.IsAny() {
				packet.Service = req.Service // the application's own port definition
			}
			left = left.Subtract(packet)
		}
		for _, p := range c.Paths {
			cover(p.Domain, p.Application, p.Original)
		}
		for _, d := range c.Discarded {
			cover(d.Domain, d.Application, d.Original)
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
