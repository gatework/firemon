package inventory

import (
	"errors"
	"slices"
	"time"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/query"
)

// ErrTraceChanged indicates that the supplied trace does not describe this
// inventory, observation time or request, or that its crossings were edited.
var ErrTraceChanged = errors.New("inventory: trace differs from the located request")

// placement is a private snapshot of the planning inputs. A roster belongs
// to exactly one immutable inventory generation. At shares that generation,
// whereas New and Applied always create another, even with identical names.
type placement struct {
	roster  *Roster
	request query.Request
	hops    []locatedHop
}

type locatedHop struct {
	cluster, id, firewall string
	devices               []Device
	upstream              []Upstream
	parts                 []Part
}

func (inv *Inventory) bindPlacement(t *Trace, req query.Request) {
	req.Users = slices.Clone(req.Users)
	req.URLCategories = slices.Clone(req.URLCategories)
	req.Applications = slices.Clone(req.Applications)
	req.DstDomains = slices.Clone(req.DstDomains)
	// Concrete DNS answers are already represented on the located parts.
	// A caller's mutable DNS map is never used as a planning input.
	req.Resolved = nil
	p := &placement{roster: inv.roster, request: req, hops: make([]locatedHop, len(t.Crossings))}
	for i, c := range t.Crossings {
		p.hops[i] = locatedHop{
			cluster: c.Cluster, id: c.ClusterID, firewall: c.Firewall, devices: slices.Clone(c.Devices),
			upstream: slices.Clone(c.Upstream), parts: cloneParts(c.Crossed),
		}
	}
	t.placement = p
}

func (p *placement) matches(inv *Inventory, t Trace, in design.Intent) bool {
	if p == nil || !inv.matchesObservation(p.roster, p.request.At) || !t.At.Equal(p.request.At) ||
		len(p.hops) != len(t.Crossings) || !sameRequest(p.request, in) {
		return false
	}
	for i, h := range p.hops {
		c := t.Crossings[i]
		if c.Cluster != h.cluster || c.ClusterID != h.id || c.Firewall != h.firewall ||
			!slices.Equal(c.Devices, h.devices) || !slices.EqualFunc(c.Crossed, h.parts, samePart) ||
			!slices.EqualFunc(c.Upstream, h.upstream, sameArrival) {
			return false
		}
	}
	return true
}

func (inv *Inventory) matchesObservation(roster *Roster, at time.Time) bool {
	return roster == inv.roster && !at.IsZero() && (inv.fixedAt.IsZero() || at.Equal(inv.fixedAt))
}

func sameRequest(req query.Request, in design.Intent) bool {
	return req.Src.Equal(in.Src) && req.Dst.Equal(in.Dst) && req.Service.Equal(in.Service) &&
		req.Strict == in.Strict && req.VirtualRouter == in.VirtualRouter && req.IngressInterface == in.IngressInterface &&
		req.FromZone == in.FromZone && req.ToZone == in.ToZone && slices.Equal(req.Users, in.Users) &&
		slices.Equal(req.URLCategories, in.URLCategories) && slices.Equal(req.Applications, in.Applications) &&
		slices.Equal(req.DstDomains, in.DstDomains)
}

func sameArrival(a, b Upstream) bool {
	return a.target == b.target && a.Cluster == b.Cluster && a.Domain == b.Domain && a.Original.Equal(b.Original) && a.Translated.Equal(b.Translated)
}

func samePart(a, b Part) bool {
	return a.Src.Equal(b.Src) && a.Dst.Equal(b.Dst) && a.Service.Equal(b.Service) &&
		a.FromZone == b.FromZone && a.ToZone == b.ToZone && a.VirtualRouter == b.VirtualRouter &&
		a.IngressInterface == b.IngressInterface && slices.Equal(a.DstDomains, b.DstDomains) &&
		a.ApplicationMember == b.ApplicationMember && slices.Equal(a.Applications, b.Applications)
}

func cloneParts(src []Part) []Part {
	parts := slices.Clone(src)
	for i := range parts {
		parts[i].Applications = slices.Clone(parts[i].Applications)
		parts[i].DstDomains = slices.Clone(parts[i].DstDomains)
	}
	return parts
}
