package inventory

import (
	"cmp"
	"context"
	"fmt"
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

// PlanTraceContext designs the located parts with cancellation between candidate proofs.
func (inv *Inventory) PlanTraceContext(ctx context.Context, t Trace, intent design.Intent) ([]ClusterPlan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ctx = query.WithWorkBudget(ctx, 0)
	fixed, _, err := inv.At(t.At)
	if err != nil {
		return nil, err
	}
	var out []ClusterPlan
	for _, c := range t.Crossings {
		if len(c.Crossed) == 0 {
			continue
		}
		m := inv.primary(c.Cluster)
		if m == nil {
			return nil, fmt.Errorf("inventory: no evaluated member for cluster %q", c.Cluster)
		}
		plan, err := fixed.planCluster(ctx, m, c.Crossed, intent)
		if err != nil {
			return nil, fmt.Errorf("inventory: %s: %w", c.Cluster, err)
		}
		out = append(out, ClusterPlan{Cluster: c.Cluster, Firewall: m.name, Part: c.Crossed[0], Parts: c.Crossed, Plan: plan})
	}
	if query.WorkExhausted(ctx) {
		for i := range out {
			out[i].Plan.Verified = false
			out[i].Plan.VerifyError = errEvaluationLimit.Error()
		}
	}
	return out, nil
}

// planCluster designs every part crossing one cluster as one change: each
// part is designed on the configuration the parts before it leave, so the
// rules number on, objects are created once, and the firewall gets one set
// of commands.
func (inv *Inventory) planCluster(ctx context.Context, m *member, parts []Part, intent design.Intent) (*design.Plan, error) {
	fw := m.fw
	opts := design.Options{Now: inv.now, Naming: m.naming, Capabilities: m.caps}
	planner := design.New(fw, opts)
	var plans []*design.Plan
	var intents []design.Intent
	for i, p := range parts {
		if !query.TakeWork(ctx, 1) {
			return &design.Plan{Intent: intent, Status: design.StatusIndeterminate, VerifyError: errEvaluationLimit.Error()}, nil
		}
		part := intent
		if len(p.Applications) > 0 {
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
		plan, err := planner.PlanContext(ctx, part)
		if err != nil {
			return nil, err
		}
		plans, intents = append(plans, plan), append(intents, part)
		if i == len(parts)-1 || len(plan.Changes) == 0 {
			continue
		}
		if fw, err = plan.ApplyTo(fw); err != nil {
			return nil, err
		}
		planner = design.New(fw, opts)
	}
	merged := design.Merge(plans...)
	if len(plans) < 2 {
		return merged, nil
	}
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
	Cluster  string
	Firewall string
	// Part is the first part; Parts are all of them.
	Part  Part
	Parts []Part
	Plan  *design.Plan
}
