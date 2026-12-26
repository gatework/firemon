package access

import "github.com/gatework/firemon/design"

// Publication is the requested server behind a public destination. BackendHops
// are the policy evidence obtained by locating the server directly when the
// public packet could not be traced. They are not traversed by that packet.
type Publication struct {
	Backend string `json:"backend"`
	Service string `json:"service"`
	// PlanStatus describes the NAT design. An added rule is still absent from the device.
	PlanStatus          design.NATStatus `json:"plan_status"`
	BackendHops         []Hop            `json:"backend_hops,omitempty"`
	BackendApplications []string         `json:"backend_applications,omitempty"`
}

// PolicyHops returns the path on which the actual access rules were evaluated.
func (f Flow) PolicyHops() []Hop {
	if f.Publication != nil && len(f.Publication.BackendHops) > 0 {
		return f.Publication.BackendHops
	}
	return f.Hops
}

func publicationPlans(firewalls []ClusterAssessment) map[string]*design.Plan {
	var plans map[string]*design.Plan
	for _, fw := range firewalls {
		p := fw.Plan
		if p == nil || p.NAT == nil || p.Intent.NAT == nil || p.Intent.NAT.Mode == design.NATModeSource {
			continue
		}
		if plans == nil {
			plans = make(map[string]*design.Plan)
		}
		plans[fw.Cluster] = p
	}
	return plans
}

func publicationStatus(plan *design.Plan, status FlowStatus) FlowStatus {
	if plan == nil {
		return status
	}
	switch plan.NAT.Status {
	case design.NATStatusAdded:
		if plan.Verified && status != FlowIndeterminate && status != FlowUnlocated {
			return FlowNeedChange
		}
		return FlowIndeterminate
	case design.NATStatusConflict, design.NATStatusIndeterminate, design.NATStatusNeedsAddress:
		return FlowIndeterminate
	case design.NATStatusSatisfied, design.NATStatusUnset:
		return status
	}
	return status
}

func publishedFlow(f Flow, plans map[string]*design.Plan) Flow {
	var selected *design.Plan
	var address string
	var ambiguous bool
	for _, h := range f.Hops {
		p := plans[h.Cluster]
		if p == nil {
			continue
		}
		if p.NAT.Address != "" {
			ambiguous = ambiguous || (address != "" && address != p.NAT.Address)
			address = p.NAT.Address
		}
		f.Status = publicationStatus(p, f.Status)
		if selected == nil || p.NAT.Status > selected.NAT.Status {
			selected = p
		}
	}
	if selected == nil {
		return f
	}
	backend := selected.Intent
	public := selected.NAT.Address
	if backend.NAT.Address.IsValid() {
		public = backend.NAT.Address.String()
	}
	svc, err := design.PublishedService(backend.Service, backend.NAT.Port)
	if err != nil {
		f.Status = FlowIndeterminate
	}
	pub := &Publication{Backend: backend.Dst.String(), Service: backend.Service.String(), PlanStatus: selected.NAT.Status}
	if ambiguous {
		public = ""
	}
	if f.Dst != public || f.Service != svc.String() {
		if ambiguous || selected.NAT.Status == design.NATStatusSatisfied {
			pub.PlanStatus, f.Status = design.NATStatusIndeterminate, FlowIndeterminate
		}
		// The locator used the real server to establish its policy evidence.
		pub.BackendHops, f.Hops = f.Hops, nil
		pub.BackendApplications, f.Applications = f.Applications, nil
	} else if pub.PlanStatus == design.NATStatusSatisfied {
		return f
	}
	f.Publication, f.Dst, f.Service = pub, public, svc.String()
	return f
}
