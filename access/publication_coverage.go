package access

import (
	"context"
	"net/netip"
	"slices"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

type verifiedPublication struct {
	request query.Request
	trace   inventory.Trace
}

// Publication and access rules are a single proof. Replay the verified
// backend plans, then locate the client-facing packet on the resulting fleet.
func publicationCoverage(ctx context.Context, inv *inventory.Inventory, tr inventory.Trace, located query.Request, intent design.Intent, plans []inventory.ClusterPlan) (planCoverage, error) {
	public, known, err := publicationRequest(located, intent, plans)
	if err != nil {
		return planCoverage{}, err
	}
	public.Strict = true
	part := requestPart{request: public, space: public.Space(), issue: scopeIssue(tr, plans, true), trace: tr}
	var after inventory.Trace
	switch {
	case part.issue.Code != "":
	case !known || !allUsable(plans) || !sameParticipants(tr, plans):
		part.issue = ReviewIssue{Code: PublicationPath}
	default:
		after, part.issue, err = verifyPublishedPath(ctx, inv, public, plans)
		if err != nil {
			return planCoverage{}, err
		}
	}
	d := planCoverage{changed: map[string][]requestPart{}}
	if part.issue.Code != "" {
		d.pending = []Scope{part.display()}
		d.pendingParts = []requestPart{part}
		return d, nil
	}
	d.plans = plans
	d.publication = &verifiedPublication{request: public, trace: after}
	for _, cp := range plans {
		if cp.Plan.Ready() {
			d.changed[cp.Cluster] = []requestPart{part}
		}
	}
	return d, nil
}

func publicationRequest(located query.Request, intent design.Intent, plans []inventory.ClusterPlan) (query.Request, bool, error) {
	if intent.NAT.Mode == design.NATModeSource {
		return located, true, nil
	}
	public := intent.NAT.Address
	if !public.IsValid() {
		public = reusedPublication(plans)
	}
	req := located
	svc, err := design.PublishedService(intent.Service, intent.NAT.Port)
	if err != nil {
		return req, false, err
	}
	req.Service = svc
	if !public.IsValid() {
		req.Dst = traffic.AddressSet{}
		return req, false, nil
	}
	req.Dst = traffic.NewAddressSet(netip.PrefixFrom(public, public.BitLen()))
	for _, cp := range plans {
		if cp.Plan != nil && cp.Plan.NAT != nil && cp.Plan.NAT.Address != "" && cp.Plan.NAT.Address != public.String() {
			return req, false, nil
		}
	}
	return req, true, nil
}

func verifyPublishedPath(ctx context.Context, inv *inventory.Inventory, public query.Request, plans []inventory.ClusterPlan) (inventory.Trace, ReviewIssue, error) {
	after, err := inv.AppliedContext(ctx, plans)
	if err != nil {
		return inventory.Trace{}, ReviewIssue{}, err
	}
	tr, err := after.LocateContext(ctx, public)
	if err != nil {
		return inventory.Trace{}, ReviewIssue{}, err
	}
	if tr.Verdict != query.VerdictAllowed || !sameParticipants(tr, plans) || scopeIssue(tr, plans, true).Code != "" {
		return tr, ReviewIssue{Code: PublicationPath}, nil
	}
	missing, _ := ClientCoverage(tr, public.Space(), "", "", nil)
	if !missing.IsEmpty() {
		return tr, ReviewIssue{Code: PublicationPath}, nil
	}
	return tr, ReviewIssue{}, nil
}

func sameParticipants(t inventory.Trace, plans []inventory.ClusterPlan) bool {
	return len(plans) > 0 && len(t.Crossings) == len(plans) && !slices.ContainsFunc(plans, func(p inventory.ClusterPlan) bool {
		return !slices.ContainsFunc(t.Crossings, func(c inventory.Crossing) bool { return c.Cluster == p.Cluster && len(c.Crossed) > 0 })
	})
}

// locatePublished locates the request as clients send it: to the published
// address when destination or static NAT already maps it, else to the
// server itself (an unpublished address ends at the firewall).
func locatePublished(ctx context.Context, inv *inventory.Inventory, req query.Request, nat design.NATIntent, plans []inventory.ClusterPlan) (inventory.Trace, query.Request, error) {
	address := nat.Address
	if !address.IsValid() && nat.Mode != design.NATModeSource {
		address = reusedPublication(plans)
	}
	if nat.Mode != design.NATModeSource && address.IsValid() {
		pub := req
		svc, err := design.PublishedService(req.Service, nat.Port)
		if err != nil {
			return inventory.Trace{}, req, err
		}
		pub.Dst, pub.Service = traffic.NewAddressSet(netip.PrefixFrom(address, address.BitLen())), svc
		if tr, err := inv.LocateContext(ctx, pub); err != nil || len(tr.Crossings) > 0 {
			return tr, pub, err
		}
	}
	tr, err := inv.LocateContext(ctx, req)
	return tr, req, err
}

// reusedPublication returns the public address the plans agree to reuse.
func reusedPublication(plans []inventory.ClusterPlan) netip.Addr {
	var addr netip.Addr
	for _, cp := range plans {
		p := cp.Plan
		if p == nil || p.NAT == nil || !p.NAT.Reused {
			continue
		}
		a, err := netip.ParseAddr(p.NAT.Address)
		if err != nil || (addr.IsValid() && a != addr) {
			return netip.Addr{}
		}
		addr = a
	}
	return addr
}
