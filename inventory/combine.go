package inventory

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/query"
)

// planInput retains the actual per-hop inputs, including translated ports
// and interface pinning. Parts displayed in a public report are never used
// to widen a request when combining independently proved changes.
type planInput struct {
	cluster, firewall string
	parts             []Part
	intents           []design.Intent
}

type boundPlan struct {
	roster   *Roster
	at       time.Time
	input    planInput
	expected string
}

func (cp ClusterPlan) boundTo(inv *Inventory) bool {
	b := cp.bound
	if b == nil || cp.Plan == nil || !inv.matchesObservation(b.roster, b.at) ||
		cp.Cluster != b.input.cluster || cp.Firewall != b.input.firewall ||
		!samePart(cp.Part, b.input.parts[0]) || !slices.EqualFunc(cp.Parts, b.input.parts, samePart) ||
		cp.Plan.ExpectedFingerprint() != b.expected || cp.Plan.ValidateInputs(b.input.intents) != nil {
		return false
	}
	return !slices.ContainsFunc(cp.Plan.Steps(), func(step design.Step) bool { return !step.At.Equal(b.at) })
}

// CombinePlansContext designs a union of independently located and verified
// plans on their original inventory snapshot. Each cluster is replayed in
// input order from its original baseline, including verified unchanged hops.
func (inv *Inventory) CombinePlansContext(ctx context.Context, selected []ClusterPlan) ([]ClusterPlan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(selected) == 0 {
		return nil, nil
	}
	ctx = query.WithWorkBudget(ctx, 0)
	var at time.Time
	var inputs []planInput
	index := make(map[string]int)
	for _, cp := range selected {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		b := cp.bound
		if !cp.boundTo(inv) || (!at.IsZero() && !at.Equal(b.at)) {
			return nil, ErrTraceChanged
		}
		at = b.at
		i, ok := index[cp.Cluster]
		if !ok {
			i = len(inputs)
			index[cp.Cluster] = i
			inputs = append(inputs, planInput{cluster: cp.Cluster, firewall: cp.Firewall})
		}
		for j, part := range b.input.parts {
			intent := b.input.intents[j]
			// Empty selectors normally inherit from the original ticket.
			// Different targets of this union can have different defaults.
			part.Service = intent.Service
			if part.ApplicationMember == "" {
				part.Applications = intent.Applications
			}
			inputs[i].parts = append(inputs[i].parts, part)
			inputs[i].intents = append(inputs[i].intents, intent)
		}
	}
	return inv.planInputs(ctx, at, inputs)
}

func (inv *Inventory) planInputs(ctx context.Context, at time.Time, inputs []planInput) ([]ClusterPlan, error) {
	fixed, _, err := inv.At(at)
	if err != nil {
		return nil, err
	}
	var out []ClusterPlan
	for _, input := range inputs {
		m := inv.primary(input.cluster)
		if m == nil || m.name != input.firewall {
			return nil, ErrTraceChanged
		}
		plan, err := fixed.planCluster(ctx, m, input.intents)
		if err != nil {
			return nil, fmt.Errorf("inventory: %s: %w", input.cluster, err)
		}
		parts := cloneParts(input.parts)
		cp := ClusterPlan{Cluster: input.cluster, Firewall: m.name, Part: parts[0], Parts: parts, Plan: plan}
		if plan.Verified && (plan.Ready() || plan.Status == design.StatusNoChange) {
			// Steps owns its selectors, independent of the original Intent.
			input.intents = make([]design.Intent, 0, len(parts))
			for _, step := range plan.Steps() {
				input.intents = append(input.intents, step.Intent)
			}
			if len(input.intents) != len(parts) {
				return nil, ErrTraceChanged
			}
			cp.bound = &boundPlan{roster: inv.roster, at: at, input: input, expected: plan.ExpectedFingerprint()}
		}
		out = append(out, cp)
	}
	if query.WorkExhausted(ctx) {
		for i := range out {
			out[i].bound = nil
			out[i].Plan.Verified = false
			out[i].Plan.VerifyError = errEvaluationLimit.Error()
		}
	}
	return out, ctx.Err()
}
