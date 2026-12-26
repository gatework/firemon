package design

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// verifyMappingScope checks where a new NAT rule actually takes effect.
func (n natPlan) verifyMappingScope(ctx context.Context, before, after *firemon.Firewall, id string, at time.Time) error {
	if n.postRouting && n.intent.NAT.Mode == NATModeSource {
		if err := n.checkSourceAliases(ctx, after, id, at); err != nil {
			return err
		}
	}
	static := n.intent.NAT.Mode == NATModeStatic
	if !static && n.intent.IngressInterface == "" && n.intent.FromZone == "" && n.intent.ToZone == "" && (n.postRouting || len(after.VirtualRouters()) <= 1) {
		return nil
	}
	names := n.ingresses(after)
	if len(names) == 0 {
		return fmt.Errorf("%w: mapping has no known ingress interface", errNATUnplanned)
	}
	if static {
		return n.staticScope(ctx, before, after, names, at)
	}
	e := query.New(after, query.Options{})
	q := n.req
	q.FromZone, q.ToZone, q.VirtualRouter, q.Strict = "", "", "", true
	for _, iface := range names {
		paths, err := checkedPaths(ctx, e, iface, q)
		if err != nil {
			return err
		}
		for _, p := range paths {
			if !n.onRequestedPath(p) && n.mayTranslate(p, id) {
				return fmt.Errorf("%w: new mapping could translate traffic outside the requested zones or virtual router", errNATUnplanned)
			}
		}
	}
	return nil
}

// On separate NAT lists a source rule sees the server and translated
// service, including connections that arrived through a different VIP.
func (n natPlan) checkSourceAliases(ctx context.Context, fw *firemon.Firewall, id string, at time.Time) error {
	ctx = query.WithWorkBudget(ctx, 0)
	s := n.req.Space()
	aliases, err := originalCandidates(ctx, fw, s, traffic.NewRegion(s))
	if err != nil || aliases.IsEmpty() {
		return err
	}
	engine := query.New(fw, query.Options{})
	for _, a := range aliases.Spaces() {
		req := query.Request{Src: a.Src, Dst: a.Dst, Service: a.Service, Strict: true, At: at}
		if err := visitClientPaths(ctx, engine, req, "", func(path *query.Path) error {
			if n.mayTranslate(*path, id) {
				return fmt.Errorf("%w: source translation would also match %s", errNATUnplanned, path.Original)
			}
			return nil
		}); err != nil {
			return err
		}
	}
	return nil
}

func (n natPlan) mayTranslate(p query.Path, id string) bool {
	matches := func(rule *firemon.NATRule) bool {
		if rule == nil || rule.Spec().ID != id {
			return false
		}
		if !n.postRouting {
			return true // A single NAT list has one ID namespace.
		}
		side := firemon.NATKindDestination
		if n.intent.NAT.Mode == NATModeSource {
			side = firemon.NATKindSource
		}
		return rule.InVirtualRouter(n.req.VirtualRouter) && rule.Spec().TableSide() == side
	}
	if slices.ContainsFunc(p.NATUncertain, func(r query.NATRef) bool { return matches(r.Rule) }) {
		return true
	}
	if n.intent.NAT.Mode == NATModeSource {
		return slices.ContainsFunc(p.SourceNAT, func(h query.NATHit) bool { return matches(h.Rule) })
	}
	return p.DestinationNAT != nil && matches(p.DestinationNAT.Rule)
}

func (n natPlan) onRequestedPath(p query.Path) bool {
	return p.VirtualRouter == n.req.VirtualRouter && (n.intent.IngressInterface == "" || n.intent.IngressInterface == p.Ingress) &&
		(n.intent.FromZone == "" || n.intent.FromZone == p.From) && (n.intent.ToZone == "" || n.intent.ToZone == p.To)
}

func (n natPlan) ingresses(fw *firemon.Firewall) []string {
	var names []string
	for _, iface := range fw.Interfaces() {
		if iface.Management || iface.Zone == "" && len(iface.Addresses) == 0 {
			continue
		}
		if !n.postRouting || cmp.Or(iface.VirtualRouter, fw.Semantics().DefaultVirtualRouter) == n.req.VirtualRouter {
			names = append(names, iface.Name)
		}
	}
	return names
}

// A one-to-one mapping publishes every port of the host. The security policy
// must still deny clients and services outside the request.
func (n natPlan) staticScope(ctx context.Context, before, after *firemon.Firewall, names []string, at time.Time) error {
	timed := slices.DeleteFunc(after.Rules(), func(r *firemon.SecurityRule) bool { return !r.Scheduled() || r.Ignored() })
	instants, err := after.PolicyTimes(at, "", timed)
	if err != nil {
		return err
	}
	oldEngine, newEngine := query.New(before, query.Options{}), query.New(after, query.Options{})
	for _, iface := range names {
		for _, instant := range instants {
			if err := n.checkStaticPaths(ctx, oldEngine, newEngine, iface, query.Request{At: instant, Strict: true}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (n natPlan) checkStaticPaths(ctx context.Context, before, after *query.Engine, iface string, q query.Request) error {
	family := traffic.AnyIPv4()
	if n.public.Intersect(family).IsEmpty() {
		family = traffic.AnyIPv6()
	}
	q.Src, q.Dst, q.Service = family, n.public, traffic.AnyService()
	inbound, err := checkedPaths(ctx, after, iface, q)
	if err != nil {
		return err
	}
	for _, path := range inbound {
		if n.exposesOutside(path) {
			return fmt.Errorf("%w: static mapping could publish traffic outside the requested scope on %s -> %s", errNATUnplanned, path.From, path.To)
		}
	}
	if n.postRouting {
		return nil // The outbound rewrite follows routing and security policy.
	}
	q.Src, q.Dst = n.intent.Dst, family
	return n.checkDisplacedDestination(ctx, before, after, iface, q)
}

func checkedPaths(ctx context.Context, engine *query.Engine, iface string, q query.Request) ([]query.Path, error) {
	q.IngressInterface = iface
	res, err := engine.QueryContext(ctx, q)
	if err != nil {
		return nil, err
	}
	if res.Incomplete || res.ZonesNeeded {
		return nil, fmt.Errorf("%w: incomplete NAT exposure proof", errNATUnplanned)
	}
	return res.Paths, nil
}

func (n natPlan) exposesOutside(path query.Path) bool {
	hit := path.DestinationNAT
	if len(path.NATUncertain) == 0 && (hit == nil || hit.Static == nil || !hit.Translated.Equal(n.intent.Dst)) {
		return false
	}
	outside := traffic.NewRegion(path.Original)
	if n.onRequestedPath(path) {
		outside = outside.Subtract(n.req.Space())
	}
	denied := path.Region(query.OutcomeDeny).Union(path.Region(query.OutcomeDefault))
	for _, s := range outside.Spaces() {
		if !denied.ContainsSpace(path.PolicyPart(s)) {
			return true
		}
	}
	return false
}

// In a single first-match NAT list, the new outbound source translation can
// displace a destination translation and send permitted packets elsewhere.
func (n natPlan) checkDisplacedDestination(ctx context.Context, before, after *query.Engine, iface string, q query.Request) error {
	previous, err := checkedPaths(ctx, before, iface, q)
	if err != nil {
		return err
	}
	for _, path := range previous {
		if path.DestinationNAT == nil && len(path.NATUncertain) == 0 {
			continue
		}
		q.Src, q.Dst, q.Service = path.Original.Src, path.Original.Dst, path.Original.Service
		changed, err := checkedPaths(ctx, after, iface, q)
		if err != nil {
			return err
		}
		for _, p := range changed {
			if p.Verdict != query.VerdictDenied && (len(p.NATUncertain) != 0 || slices.ContainsFunc(p.SourceNAT, func(h query.NATHit) bool {
				return h.Translated.Equal(n.public)
			})) {
				return fmt.Errorf("%w: outbound static mapping could displace a destination translation", errNATUnplanned)
			}
		}
	}
	return nil
}
