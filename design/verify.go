package design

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

// Verification failures.
var (
	ErrNeedNotOpened  = errors.New("design: planned need is not permitted")
	ErrOutsideIntent  = errors.New("design: change permits traffic outside the intent")
	ErrConflictOpened = errors.New("design: change overrides a conflicting deny")
)

// verify applies changes to a copy of the configuration and checks the
// plan's guarantees for each need. Only a successful proof yields the
// fingerprint of the exact configuration it checked.
func (p *Planner) verify(ctx context.Context, changes []Change, intent Intent, needs []accessGap, at time.Time) (string, error) {
	cfg := p.fw.Config()
	if err := applyChanges(cfg, changes); err != nil {
		return "", err
	}
	after, err := firemon.Compile(cfg)
	if err != nil {
		return "", err
	}
	if err := p.checkScope(after, needs, intent); err != nil {
		return "", err
	}
	res, err := p.engine(after, intent).QueryContext(ctx, intent.proofRequest(at))
	if err != nil {
		return "", err
	}
	if res.Incomplete || len(res.ConfigurationGaps) > 0 {
		return "", ErrUnverifiable
	}
	if err := checkAccessGaps(res, needs); err != nil {
		return "", err
	}
	if err := checkClientScope(ctx, after, needs, at, nil); err != nil {
		return "", err
	}
	return after.Fingerprint(), nil
}

func checkAccessGaps(res *query.Result, needs []accessGap) error {
	for _, n := range needs {
		anyPermit, allPermit := policyPermits(res, n.from, n.to)
		if !n.trafficToPermit.SubtractRegion(allPermit).IsEmpty() {
			return fmt.Errorf("%w on %s -> %s", ErrNeedNotOpened, n.from, n.to)
		}
		if slices.ContainsFunc(n.conflict.Spaces(), anyPermit.Overlaps) {
			return fmt.Errorf("%w on %s -> %s", ErrConflictOpened, n.from, n.to)
		}
	}
	return nil
}

// selectorWidensIPv4 checks whether a new pair of address selectors would match
// extra IPv4 packets. A packet cannot have endpoints of different families.
func (p *Planner) selectorWidensIPv4(space traffic.Space) bool {
	sem := p.fw.Semantics()
	if !sem.IPv4InIPv6Selectors {
		return false
	}
	src := sem.PolicyAddresses(space.Src).Intersect(traffic.AnyIPv4())
	dst := sem.PolicyAddresses(space.Dst).Intersect(traffic.AnyIPv4())
	return !src.IsEmpty() && !dst.IsEmpty() && (!space.Src.ContainsSet(src) || !space.Dst.ContainsSet(dst))
}

// checkScope verifies that every rule's newly matched packets lie inside
// the intent scope of its zone pair.
func (p *Planner) checkScope(after *firemon.Firewall, needs []accessGap, intent Intent) error {
	if err := checkIngressScope(after, needs, intent); err != nil {
		return err
	}
	for _, r := range after.Rules() {
		if r.Action() != firemon.ActionPermit {
			continue
		}
		before, existed := p.fw.Rule(r.ID())
		match := r.Match()
		if !existed && r.DefaultPorts() {
			spec := r.Spec()
			apps := spec.Applications()
			if len(apps) != 1 || !slices.Equal(apps, intent.Applications) || len(spec.Services)+len(spec.ServiceEntries) != 0 {
				return fmt.Errorf("%w: application-default of rule %s", ErrOutsideIntent, r.ID())
			}
			ports, ok := after.ApplicationPorts(apps[0])
			if !ok || !p.applicationDefault(intent, ports) {
				return fmt.Errorf("%w: default service of %s", ErrOutsideIntent, apps[0])
			}
			match.Service = ports
		}
		added := []traffic.Space{match}
		if existed {
			added = r.Match().Subtract(before.Match())
		}
		if len(added) == 0 {
			continue
		}
		if len(intent.Applications) > 0 && !slices.Equal(r.Spec().Applications(), intent.Applications) {
			return fmt.Errorf("%w: application selector of rule %s", ErrOutsideIntent, r.ID())
		}
		scope, ok := scopeOf(needs, r)
		if !ok {
			return fmt.Errorf("%w: rule %s", ErrOutsideIntent, r.ID())
		}
		for _, s := range added {
			if !containsPackets(scope, s) {
				return fmt.Errorf("%w: rule %s", ErrOutsideIntent, r.ID())
			}
		}
	}
	return nil
}

// Only same-family endpoint pairs can form a packet. A projected IPv4
// source cannot widen an IPv6-only policy unless its destination admits IPv4.
func containsPackets(scope traffic.Region, s traffic.Space) bool {
	if scope.ContainsSpace(s) {
		return true
	}
	for _, family := range []traffic.AddressSet{traffic.AnyIPv4(), traffic.AnyIPv6()} {
		part := traffic.Space{Src: s.Src.Intersect(family), Dst: s.Dst.Intersect(family), Service: s.Service}
		if !part.IsEmpty() && !scope.ContainsSpace(part) {
			return false
		}
	}
	return true
}

// A zone-based security rule also applies to other interfaces in the same
// zone. A scoped permit can be verified only when they are in scope too.
func checkIngressScope(after *firemon.Firewall, needs []accessGap, intent Intent) error {
	if intent.VirtualRouter == "" && intent.IngressInterface == "" {
		return nil
	}
	for _, iface := range after.Interfaces() {
		if iface.Management || iface.Zone == "" {
			continue
		}
		vr := cmp.Or(iface.VirtualRouter, after.Semantics().DefaultVirtualRouter)
		if (intent.VirtualRouter == "" || intent.VirtualRouter == vr) &&
			(intent.IngressInterface == "" || intent.IngressInterface == iface.Name) {
			continue
		}
		if slices.ContainsFunc(needs, func(n accessGap) bool { return n.from == iface.Zone }) {
			return fmt.Errorf("%w: zone %s also accepts traffic on interface %s in virtual router %s", ErrOutsideIntent, iface.Zone, iface.Name, vr)
		}
	}
	return nil
}

// scopeOf returns the intent scope of the zone pair a changed rule is
// written for.
func scopeOf(needs []accessGap, r *firemon.SecurityRule) (traffic.Region, bool) {
	s := r.Spec()
	if len(s.From) != 1 || len(s.To) != 1 {
		return traffic.Region{}, false
	}
	for _, n := range needs {
		if n.from == s.From[0] && n.to == s.To[0] {
			return n.scope, true
		}
	}
	return traffic.Region{}, false
}

// policyPermits distinguishes a permit on any path from a permit on every
// path carrying the same policy packet between these zones.
func policyPermits(res *query.Result, from, to string) (anyPermit, allPermit traffic.Region) {
	var allowed, unsettled traffic.Region
	for i := range res.Paths {
		path := &res.Paths[i]
		if path.From != from || path.To != to {
			continue
		}
		permit := path.Region(query.OutcomePermit)
		allowed = allowed.Union(permit)
		unsettled = unsettled.Union(traffic.NewRegion(path.Policy).SubtractRegion(permit))
	}
	return allowed, allowed.SubtractRegion(unsettled)
}
