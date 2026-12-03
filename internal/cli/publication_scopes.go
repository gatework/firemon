package cli

import (
	"net/netip"
	"slices"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/report"
	"github.com/gatework/firemon/traffic"
)

// Publication and access rules are a single proof. Replay the verified
// backend plans, then locate the client-facing packet on the resulting fleet.
func publicationDelivery(inv *inventory.Inventory, tr inventory.Trace, located query.Request, intent design.Intent, plans []inventory.ClusterPlan) (scopeDelivery, error) {
	public, known, err := publicationRequest(located, intent, plans)
	if err != nil {
		return scopeDelivery{}, err
	}
	part := accessSlice{request: public, space: public.Space(), reason: scopeIssue(tr, plans, true)}
	switch {
	case part.reason != "":
	case !known || !allUsable(plans) || !sameParticipants(tr, plans):
		part.reason = reviewPublicationPath
	default:
		part.reason, err = verifyPublishedPath(inv, public, plans)
		if err != nil {
			return scopeDelivery{}, err
		}
	}
	d := scopeDelivery{changed: map[string][]report.AccessScope{}}
	if part.reason != "" {
		d.pending = []report.AccessScope{part.display()}
		return d, nil
	}
	d.plans = plans
	for _, cp := range plans {
		if cp.Plan.Ready() {
			d.changed[cp.Cluster] = []report.AccessScope{part.display()}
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

func verifyPublishedPath(inv *inventory.Inventory, public query.Request, plans []inventory.ClusterPlan) (string, error) {
	after, err := inv.Applied(plans)
	if err != nil {
		return "", err
	}
	tr, err := after.Locate(public)
	if err != nil {
		return "", err
	}
	if tr.Verdict != query.VerdictAllowed || !sameParticipants(tr, plans) || scopeIssue(tr, plans, true) != "" {
		return reviewPublicationPath, nil
	}
	missing, _ := report.ClientCoverage(tr, public.Space(), "", "", nil)
	if !missing.IsEmpty() {
		return reviewPublicationPath, nil
	}
	return "", nil
}

func sameParticipants(t inventory.Trace, plans []inventory.ClusterPlan) bool {
	return len(plans) > 0 && len(t.Crossings) == len(plans) && !slices.ContainsFunc(plans, func(p inventory.ClusterPlan) bool {
		return !slices.ContainsFunc(t.Crossings, func(c inventory.Crossing) bool { return c.Cluster == p.Cluster && len(c.Crossed) > 0 })
	})
}
