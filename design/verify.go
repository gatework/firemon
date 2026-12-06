package design

import (
	"cmp"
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
// plan's guarantees for each need.
func (p *Planner) verify(changes []Change, intent Intent, needs []accessGap, at time.Time) error {
	cfg := p.fw.Config()
	if err := applyChanges(cfg, changes); err != nil {
		return err
	}
	after, err := firemon.Compile(cfg)
	if err != nil {
		return err
	}
	if err := p.checkScope(after, needs, intent); err != nil {
		return err
	}
	res, err := p.engine(after, intent).Query(intent.Request(at))
	if err != nil {
		return err
	}
	for _, n := range needs {
		permitted := permittedOn(res, n.from, n.to)
		if !n.trafficToPermit.SubtractRegion(permitted).IsEmpty() {
			return fmt.Errorf("%w on %s -> %s", ErrNeedNotOpened, n.from, n.to)
		}
		for _, s := range n.conflict.Spaces() {
			if !permitted.Intersect(s).IsEmpty() {
				return fmt.Errorf("%w on %s -> %s", ErrConflictOpened, n.from, n.to)
			}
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

// permittedOn returns the permitted policy space of one zone pair.
func permittedOn(res *query.Result, from, to string) traffic.Region {
	var out traffic.Region
	for i := range res.Paths {
		path := &res.Paths[i]
		if path.From != from || path.To != to {
			continue
		}
		out = out.Union(path.Region(query.OutcomePermit))
	}
	return out
}

// narrowing reports issue kinds that only narrow a rule within its
// address and service match.
func narrowing(k firemon.IssueKind) bool {
	return k == firemon.IssueKindApplication || k == firemon.IssueKindURLCategory || k == firemon.IssueKindUser
}

// onlyNarrowDenies reports whether the rules that may match first are deny
// rules that only add criteria the model cannot see, such as applications,
// URL categories or users: they block specific applications or users
// within any traffic, and a permit for the rest is what the intent asks.
func onlyNarrowDenies(rules []*firemon.SecurityRule) bool {
	for _, r := range rules {
		if r.Action() != firemon.ActionDeny {
			return false
		}
		for _, is := range r.Issues() {
			if !narrowing(is.Kind) {
				return false
			}
		}
	}
	return len(rules) > 0
}
