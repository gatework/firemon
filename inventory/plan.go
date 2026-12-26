package inventory

import (
	"cmp"
	"context"
	"time"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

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

// PlanTraceContext designs only parts captured by Locate on this inventory.
// A changed request, observation, member or crossing returns ErrTraceChanged.
func (inv *Inventory) PlanTraceContext(ctx context.Context, t Trace, intent design.Intent) ([]ClusterPlan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx = query.WithWorkBudget(ctx, 0)
	if !t.placement.matches(inv, t, intent) {
		return nil, ErrTraceChanged
	}
	var inputs []planInput
	for _, hop := range t.placement.hops {
		if len(hop.parts) == 0 {
			continue
		}
		input := planInput{cluster: hop.cluster, firewall: hop.firewall, parts: hop.parts}
		for _, p := range hop.parts {
			input.intents = append(input.intents, p.intent(intent))
		}
		inputs = append(inputs, input)
	}
	return inv.planInputs(ctx, t.At, inputs)
}

func (p Part) intent(intent design.Intent) design.Intent {
	part := intent
	if p.ApplicationMember != "" {
		part.Applications = []string{p.ApplicationMember}
	} else if len(p.Applications) > 0 {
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
	return part
}

// planCluster designs every part crossing one cluster as one change: each
// part is designed on the configuration the parts before it leave, so the
// rules number on, objects are created once, and the firewall gets one set
// of commands.
func (inv *Inventory) planCluster(ctx context.Context, m *member, intents []design.Intent) (*design.Plan, error) {
	fw := m.fw
	opts := design.Options{Now: inv.now, Naming: m.naming, Capabilities: m.caps}
	planner := design.New(fw, opts)
	var plans []*design.Plan
	for i, part := range intents {
		if !query.TakeWork(ctx, 1) {
			return &design.Plan{Intent: part, Status: design.StatusIndeterminate, VerifyError: errEvaluationLimit.Error()}, nil
		}
		plan, err := planner.PlanContext(ctx, part)
		if err != nil {
			return nil, err
		}
		plans = append(plans, plan)
		if i == len(intents)-1 || len(plan.Changes) == 0 {
			continue
		}
		if fw, err = plan.ApplyTo(fw); err != nil {
			return nil, err
		}
		planner = design.New(fw, opts)
	}
	if len(plans) == 1 {
		return plans[0], nil
	}
	merged := design.Merge(plans...)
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
	bound    *boundPlan
	Cluster  string
	Firewall string
	// Part is the first part; Parts are all of them.
	Part  Part
	Parts []Part
	Plan  *design.Plan
}
