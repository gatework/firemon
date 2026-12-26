package design

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// errNATUnplanned carries why the NAT part could not be designed.
var errNATUnplanned = errors.New("design: NAT")

// natPlan is the NAT part being designed.
type natPlan struct {
	intent      Intent
	req         query.Request // the traffic as it arrives, before NAT
	postRouting bool          // source NAT matches the translated traffic on separate lists
	paths       []query.Path
	public      traffic.AddressSet
	service     traffic.ServiceSet // published service of destination NAT
}

// planNAT designs the NAT part of intent on p.fw. It returns the outcome,
// the changes (with the objects they need), and the intent of the access
// part: the traffic as the firewall sees it before NAT.
func (p *Planner) planNAT(ctx context.Context, intent Intent, at time.Time) (NATOutcome, []Change, Intent) {
	n, _, out := p.observeNAT(ctx, intent, at)
	access := intent
	access.NAT = nil
	if !n.public.IsEmpty() {
		access.Dst, access.Service = n.public, n.service
	}
	if out.Status != NATStatusUnset {
		return out, nil, access
	}
	if !intent.Until.IsZero() || intent.Schedule != "" {
		return NATOutcome{Status: NATStatusIndeterminate, Reason: "a new NAT mapping would remain active outside the access window"}, nil, access
	}
	if taken, conflict := n.taken(); conflict && !intent.OverrideNAT {
		taken.Address, taken.Reused = out.Address, out.Reused
		return taken, nil, access
	}
	addr := intent.NAT.Address
	if !n.public.IsEmpty() {
		addr, _ = n.public.Single()
	}
	out, changes := p.addNAT(ctx, n, addr, out.Reused)
	return out, changes, access
}

// observeNAT inspects the first translation and its coverage without proposing
// changes. An unset outcome means the observed mapping does not cover the intent.
func (p *Planner) observeNAT(ctx context.Context, intent Intent, at time.Time) (natPlan, *query.Result, NATOutcome) {
	n := natPlan{intent: intent, req: intent.Request(at), postRouting: p.fw.Semantics().NATOrder != firemon.NATOrderSingle}
	n.req.VirtualRouter = cmp.Or(n.req.VirtualRouter, p.fw.Semantics().DefaultVirtualRouter)
	in := intent.NAT
	if in.Mode != NATModeSource {
		svc, err := publishedService(intent.Service, in.Port)
		if err != nil {
			return n, nil, NATOutcome{Status: NATStatusIndeterminate, Reason: err.Error()}
		}
		n.service = svc
		if !singleHost(intent.Dst) {
			return n, nil, NATOutcome{Status: NATStatusIndeterminate, Reason: "destination and static NAT publish one server"}
		}
	}
	engine := p.engine(p.fw, intent)
	addr, reused, reason := p.publicAddress(ctx, n, engine)
	if in.Mode != NATModeSource {
		if reason != "" {
			return n, nil, NATOutcome{Status: NATStatusNeedsAddress, Reason: reason}
		}
		n = n.withPublication(addr)
		if !sameNATFamily(n.public, intent.Dst) {
			return n, nil, NATOutcome{Status: NATStatusIndeterminate, Reason: natFamilyReason}
		}
	}
	res, err := engine.QueryContext(ctx, n.req)
	if why := natCoverage(res, err); why != "" {
		return n, res, NATOutcome{Status: NATStatusIndeterminate, Reason: why}
	}
	n.paths = res.Paths
	if in.Mode == NATModeSource && addr.IsValid() && slices.ContainsFunc(n.paths, func(path query.Path) bool {
		return !sameNATFamily(path.Original.Src, host(addr))
	}) {
		return n, res, NATOutcome{Status: NATStatusIndeterminate, Reason: natFamilyReason}
	}
	out := p.currentNAT(ctx, p.fw, n, at)
	if in.Mode != NATModeSource {
		out.Address, out.Reused = addr.String(), reused
	}
	return n, res, out
}

func (p *Planner) addNAT(ctx context.Context, n natPlan, addr netip.Addr, reused bool) (NATOutcome, []Change) {
	selectors := n.req.Space()
	if n.intent.NAT.Mode == NATModeStatic {
		// Either endpoint of a bidirectional mapping can receive packets
		// from any peer, independent of the access request's source.
		selectors = traffic.Space{Src: n.intent.Dst.Union(n.public), Dst: traffic.AnyAddress()}
	}
	if p.selectorWidensIPv4(selectors) {
		return NATOutcome{Status: NATStatusIndeterminate, Reason: "the new NAT selector would also match IPv4 traffic outside the request"}, nil
	}
	path := n.paths[0]
	for _, other := range n.paths[1:] {
		if other.From != path.From || other.To != path.To || other.Egress != path.Egress {
			return NATOutcome{Status: NATStatusIndeterminate, Reason: "the intent leaves by several egresses; plan each separately"}, nil
		}
	}
	if n.intent.NAT.Mode == NATModeSource && !addr.IsValid() {
		egress := cmp.Or(n.intent.NAT.Interface, path.Egress)
		pool := p.egressPool(egress, path.Original.Src, n.req.VirtualRouter)
		if !pool.IsEmpty() {
			addr, reused = hostOf(pool)
			if !reused {
				return NATOutcome{Status: NATStatusNeedsAddress, Reason: fmt.Sprintf("egress %s has multiple source NAT addresses %s", egress, pool)}, nil
			}
		}
	}
	cat := p.catalog()
	out, change, err := p.natRule(n, cat, addr, reused)
	if err != nil {
		return NATOutcome{Status: NATStatusIndeterminate, Reason: err.Error()}, nil
	}
	changes := append(slices.Clone(cat.created), change)
	if err := p.verifyNAT(ctx, n, out.Rule, changes, n.req.At); err != nil {
		return NATOutcome{Status: NATStatusIndeterminate, Reason: err.Error()}, nil
	}
	return out, changes
}

const natFamilyReason = "cross-family NAT cannot be verified"

func sameNATFamily(a, b traffic.AddressSet) bool {
	return !a.IsEmpty() && !b.IsEmpty() && (traffic.AnyIPv4().ContainsSet(a) && traffic.AnyIPv4().ContainsSet(b) ||
		traffic.AnyIPv6().ContainsSet(a) && traffic.AnyIPv6().ContainsSet(b))
}

func natPaths(ctx context.Context, engine *query.Engine, req query.Request) ([]query.Path, string) {
	res, err := engine.QueryContext(ctx, req)
	if why := natCoverage(res, err); why != "" {
		return nil, why
	}
	return res.Paths, ""
}

func natCoverage(res *query.Result, err error) string {
	if err != nil || len(res.Paths) == 0 {
		return "no path through the firewall"
	}
	if res.Incomplete || res.ZonesNeeded || !res.Unrouted.IsEmpty() {
		return "NAT paths do not cover the whole request"
	}
	return ""
}

func (n natPlan) withPublication(addr netip.Addr) natPlan {
	n.public = host(addr)
	n.req.Dst, n.req.Service = n.public, n.service
	return n
}

// current reports whether the rules that match first already translate
// every path as asked, or cannot be evaluated.
func (n natPlan) current() NATOutcome {
	var existing []string
	complete := true
	for _, path := range n.paths {
		if len(path.NATUncertain) > 0 || path.Incomplete {
			return NATOutcome{Status: NATStatusIndeterminate, Reason: "NAT rules or paths cannot be evaluated completely"}
		}
		if h := path.DestinationNAT; h != nil && !sameNATFamily(path.Original.Dst, h.Translated) {
			return NATOutcome{Status: NATStatusIndeterminate, Reason: natFamilyReason}
		}
		if slices.ContainsFunc(path.SourceNAT, func(h query.NATHit) bool { return !sameNATFamily(path.Original.Src, h.Translated) }) {
			return NATOutcome{Status: NATStatusIndeterminate, Reason: natFamilyReason}
		}
		ids, ok := n.translations(path)
		complete = complete && ok
		for _, id := range ids {
			if !slices.Contains(existing, id) {
				existing = append(existing, id)
			}
		}
	}
	if !complete || len(existing) == 0 {
		return NATOutcome{}
	}
	return NATOutcome{Status: NATStatusSatisfied, Existing: existing}
}

// translations proves coverage of each packet on this path. Separate source
// rules can jointly cover the path or leave an untranslated remainder.
func (n natPlan) translations(path query.Path) ([]string, bool) {
	if n.intent.NAT.Mode != NATModeSource {
		h := path.DestinationNAT
		if h == nil || !n.wanted(*h) {
			return nil, false
		}
		return []string{hitID(*h)}, true
	}
	if n.intent.NAT.Interface != "" && n.intent.NAT.Interface != path.Egress {
		return nil, false
	}
	space := path.Original
	if n.postRouting {
		space = path.Policy
	}
	missing := traffic.NewRegion(space)
	var ids []string
	for _, h := range path.SourceNAT {
		if !n.wanted(h) {
			return nil, false
		}
		missing = missing.SubtractRegion(h.Space)
		ids = append(ids, hitID(h))
	}
	return ids, missing.IsEmpty()
}

// taken reports a published address and port that the first matching
// rule already sends to another server: moving a new rule in front would
// silently take the traffic away from it.
func (n natPlan) taken() (NATOutcome, bool) {
	if n.intent.NAT.Mode == NATModeSource {
		return NATOutcome{}, false
	}
	for _, path := range n.paths {
		if h := path.DestinationNAT; h != nil && !n.wanted(*h) {
			return NATOutcome{
				Status: NATStatusConflict, Existing: []string{hitID(*h)},
				Reason: n.public.String() + " " + n.service.String() + " is already published to " + h.Translated.String(),
			}, true
		}
	}
	return NATOutcome{}, false
}

// PublishedService is the service clients reach for destination NAT: the
// intent's service on the published port, or unchanged when port is zero.
func PublishedService(s traffic.ServiceSet, port uint16) (traffic.ServiceSet, error) {
	return publishedService(s, port)
}

// wanted reports whether a translation is the one asked for.
func (n natPlan) wanted(h query.NATHit) bool {
	in := n.intent.NAT
	switch in.Mode {
	case NATModeSource:
		return !in.Address.IsValid() || h.Translated.Equal(host(in.Address))
	case NATModeDestination, NATModeStatic:
		if !h.Translated.Equal(n.intent.Dst) {
			return false
		}
		if in.Mode == NATModeStatic && h.Static == nil {
			return false
		}
		var port uint16
		if h.Rule != nil {
			port = h.Rule.Translation(firemon.NATKindDestination).Port
		}
		if port == 0 {
			return n.service.Equal(n.intent.Service)
		}
		want, ok := singlePort(n.intent.Service)
		return ok && port == want
	case NATModeUnset:
	}
	return false
}

func hitID(h query.NATHit) string {
	if h.Rule != nil {
		return h.Rule.Spec().ID
	}
	return "static " + h.Static.Spec().ID
}

// verifyNAT applies the NAT changes and checks that every path of the
// intent is now translated as asked by the new rule.
func (p *Planner) verifyNAT(ctx context.Context, n natPlan, id string, changes []Change, at time.Time) error {
	cfg := p.fw.Config()
	if err := applyChanges(cfg, changes); err != nil {
		return err
	}
	after, err := firemon.Compile(cfg)
	if err != nil {
		return err
	}
	res, err := p.engine(after, n.intent).QueryContext(ctx, n.req)
	if err != nil {
		return err
	}
	if res.Incomplete || res.ZonesNeeded || !res.Unrouted.IsEmpty() {
		return fmt.Errorf("%w: incomplete NAT paths", errNATUnplanned)
	}
	n.paths = res.Paths
	if p.currentNAT(ctx, after, n, at).Status != NATStatusSatisfied {
		return fmt.Errorf("%w: the effective translations do not cover the request", errNATUnplanned)
	}
	return n.verifyMappingScope(ctx, p.fw, after, id, at)
}

// currentNAT proves both halves of a static publication. An earlier source
// rule can override it even when inbound packets reach the correct server.
func (p *Planner) currentNAT(ctx context.Context, fw *firemon.Firewall, n natPlan, at time.Time) NATOutcome {
	out := n.current()
	if out.Status != NATStatusSatisfied || n.intent.NAT.Mode != NATModeStatic {
		return out
	}
	addr, _ := n.public.Single() // withPublication pins one public IP
	reverse := natPlan{intent: Intent{NAT: &NATIntent{Mode: NATModeSource, Address: addr}}, postRouting: n.postRouting}
	engine := p.engine(fw, n.intent)
	for _, forward := range n.paths {
		reverse.paths = staticReturnPaths(ctx, fw, engine, forward, at)
		if len(reverse.paths) == 0 {
			return NATOutcome{Status: NATStatusIndeterminate, Reason: "incomplete NAT exposure proof"}
		}
		result := reverse.current()
		if result.Status == NATStatusSatisfied {
			continue
		}
		if result.Status == NATStatusIndeterminate {
			return result
		}
		if len(forward.Conditions) != 0 || slices.ContainsFunc(reverse.paths, func(path query.Path) bool { return len(path.Conditions) != 0 }) {
			return NATOutcome{Status: NATStatusIndeterminate, Reason: "NAT rules or paths cannot be evaluated completely"}
		}
		return NATOutcome{Status: NATStatusConflict, Reason: "the outbound translation of the static mapping differs"}
	}
	return out
}

// staticReturnPaths starts the server's outbound connection where the forward
// packet left. Routed exits must be discovered independently. For bridged
// forwarding, the known pair of zones supplies the missing direction.
func staticReturnPaths(ctx context.Context, fw *firemon.Firewall, engine *query.Engine, forward query.Path, at time.Time) []query.Path {
	if forward.Ingress == "" || forward.Egress == "" || forward.VirtualRouter == "" || forward.EgressVirtualRouter == "" {
		return nil
	}
	req := query.Request{
		Src: forward.Translated.Dst, Dst: forward.Original.Src, Service: traffic.AnyService(),
		FromZone: forward.To, VirtualRouter: forward.EgressVirtualRouter, IngressInterface: forward.Egress, At: at,
	}
	clientZone, clientOK := fw.Zone(forward.From)
	serverZone, serverOK := fw.Zone(forward.To)
	if !clientOK || !serverOK {
		return nil
	}
	if clientZone.Mode == firemon.ZoneModeLayer2 || serverZone.Mode == firemon.ZoneModeLayer2 {
		req.ToZone = forward.From
	}
	res, err := engine.QueryContext(ctx, req)
	if err != nil || res.Incomplete || res.Unplaced || !res.Unrouted.IsEmpty() {
		return nil
	}
	for _, path := range res.Paths {
		if path.To == "" || path.EgressVirtualRouter == "" || path.Egress == "" {
			return nil
		}
	}
	return res.Paths
}
