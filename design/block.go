package design

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// ErrNotBlocked reports a block plan whose traffic is still permitted, or
// possibly permitted, on some zone pair once applied.
var ErrNotBlocked = errors.New("design: traffic is not blocked on every zone pair")

// BlockPlan is the change that blocks traffic on a firewall.
type BlockPlan struct {
	*Plan
	// BlockedBy are the deny rules that already block the traffic, when
	// no change is needed.
	BlockedBy []string
}

// PlanBlock designs the change that denies the traffic of intent between
// every pair of zones of the firewall, whatever the rules below would do:
// one deny rule for any zone, placed before the first rule that may match
// any of that traffic, so it decides first. Nothing else changes: the rule
// matches only that traffic. When every zone pair already denies all of
// it, the plan has no change and BlockedBy names the rules that do.
func (p *Planner) PlanBlock(intent Intent) (*BlockPlan, error) {
	return p.PlanBlockContext(context.Background(), intent)
}

// PlanBlockContext checks cancellation between zone pairs and before returning the proof.
func (p *Planner) PlanBlockContext(ctx context.Context, intent Intent) (*BlockPlan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	intent = cloneIntent(intent)
	if gaps := p.fw.EvaluationGaps(); len(gaps) > 0 {
		return &BlockPlan{Plan: p.unsettled(intent, gaps[0].Reason)}, nil
	}
	if why := p.selectorLimit(intent); why != "" {
		return &BlockPlan{Plan: p.unsettled(intent, why)}, nil
	}
	if !intent.Until.IsZero() || intent.NAT != nil || intent.FromZone != "" || intent.ToZone != "" || intent.VirtualRouter != "" || intent.IngressInterface != "" {
		return &BlockPlan{Plan: p.unsettled(intent, "a block with an expiry, NAT or routing restriction needs review")}, nil
	}
	space := p.blockSpace(intent)
	at := p.now()
	plan := &Plan{Kind: PlanKindAccess, Intent: intent, Baseline: p.fw.Fingerprint(), VirtualSystem: p.fw.VirtualSystem()}
	open, by, proofErr := blocked(ctx, p.fw, space, at, intent)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if proofErr != nil {
		return &BlockPlan{Plan: p.unsettled(intent, proofErr.Error())}, ctx.Err()
	}
	if !open {
		plan.Status, plan.Verified = StatusNoChange, true
		if err := plan.recordPart(p, intent, at); err != nil {
			return nil, err
		}
		plan.parts[0].block = &space
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return &BlockPlan{Plan: plan, BlockedBy: by}, nil
	}
	if p.fw.Semantics().PortServicesOnly && !space.Service.IsAny() && !portProtocols.ContainsSet(space.Service) && !p.applicationDefault(intent, space.Service) {
		return &BlockPlan{Plan: p.unsettled(intent, "the requested block needs a service the device cannot express")}, nil
	}
	space, plan.Changes = p.blockChanges(intent, space, at)
	plan.Status = StatusChange
	// A plan that fails verification is returned with the reason, not as
	// an error: the caller reports it and prints no commands.
	verr := p.verifyBlock(ctx, plan.Changes, space, intent, at)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	plan.Verified = verr == nil
	if verr != nil {
		return &BlockPlan{Plan: p.unsettled(intent, verr.Error())}, nil
	}
	if err := plan.recordPart(p, intent, at); err != nil {
		return nil, err
	}
	plan.parts[0].block = &space
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return &BlockPlan{Plan: plan}, nil
}

func (p *Planner) blockChanges(intent Intent, space traffic.Space, at time.Time) (traffic.Space, []Change) {
	cat := p.catalog()
	space.Src, space.Dst = cat.anyFor(space.Src, space.Dst), cat.anyFor(space.Dst, space.Src)
	index := cat.nextRule()
	name := p.naming.Rule(intent, index)
	if intent.Name == "" {
		name = cat.dated("B", at) // B-20261118-001: a block of the day
	}
	r := firemon.SecurityRuleSpec{Name: cat.unique(name), Description: intent.Description, Action: firemon.ActionDeny, Schedule: intent.Schedule,
		Conditions: firemon.WithApplications(nil, intent.Applications)}
	if r.Description == "" {
		r.Description = r.Name + "-By-Firemon"
	}
	if !intent.NoLog {
		r.Log = firemon.Logging{End: true, Deny: p.caps.LogDeny, Forward: p.logForwarding(intent)}
	}
	p.setRuleOperands(&r, space, intent, cat)
	r.ID = p.ruleID(r.Name, index)
	add := AddRule{Rule: r}
	if first := firstOverlapping(p.fw, space); first != nil {
		add.Before = first.ID()
	}
	return space, append(slices.Clone(cat.created), add)
}

// blockSpace follows the query contract for the default ports of a named application.
func (p *Planner) blockSpace(intent Intent) traffic.Space {
	space := traffic.Space{Src: orAny(intent.Src), Dst: orAny(intent.Dst), Service: intent.Service}
	if space.Service.IsEmpty() {
		space.Service = traffic.AnyService()
	}
	if len(intent.Applications) == 1 && space.Service.IsAny() {
		if ports, ok := p.fw.ApplicationPorts(intent.Applications[0]); ok && !ports.IsEmpty() {
			space.Service = ports
		}
	}
	return space
}

// orAny is s, or every address when s is empty.
func orAny(s traffic.AddressSet) traffic.AddressSet {
	if s.IsEmpty() {
		return traffic.AnyAddress()
	}
	return s
}

// firstOverlapping is the first rule, in force or not decidable, that may
// match some of the space on any zone pair.
func firstOverlapping(fw *firemon.Firewall, s traffic.Space) *firemon.SecurityRule {
	for _, r := range fw.Rules() {
		if !r.Ignored() && r.Bound().Overlaps(s) {
			return r
		}
	}
	return nil
}

// blocked checks for an explicit deny on every zone pair throughout the
// requested schedule. A permanent rule covering the whole space ends the
// search for relevant schedules, since later rules cannot decide a packet.
func blocked(ctx context.Context, fw *firemon.Firewall, s traffic.Space, at time.Time, intent Intent) (bool, []string, error) {
	ctx = query.WithWorkBudget(ctx, 0)
	translated := mayTranslateDestination(fw, s)
	var timed []*firemon.SecurityRule
	for _, r := range fw.Rules() {
		if r.Ignored() || !translated && !r.Bound().Overlaps(s) {
			continue
		}
		if r.Scheduled() {
			timed = append(timed, r)
			continue
		}
		from, to := r.Zones()
		if !translated && len(from) == 0 && len(to) == 0 && r.Scope() == firemon.ZoneScopeAny && r.Decidable() && r.Match().ContainsSpace(s) {
			break
		}
	}
	times, err := fw.PolicyTimes(at, intent.Schedule, timed)
	if err != nil {
		return true, nil, err
	}
	e := query.New(fw, query.Options{})
	zones := zoneNames(fw)
	var rules []string
	for _, instant := range times {
		app := ""
		if len(intent.Applications) > 0 {
			app = intent.Applications[0]
		}
		var by []string
		var open bool
		if translated {
			open, by, err = translatedBlocks(ctx, e, s, intent, instant)
		} else {
			open, by, err = blockedAt(ctx, e, zones, s, app, instant)
		}
		if err != nil || open {
			return true, nil, err
		}
		for _, id := range by {
			if !slices.Contains(rules, id) {
				rules = append(rules, id)
			}
		}
	}
	return false, rules, nil
}

func blockedAt(ctx context.Context, e *query.Engine, zones []string, s traffic.Space, app string, at time.Time) (bool, []string, error) {
	var by []string
	for _, from := range zones {
		for _, to := range zones {
			if err := ctx.Err(); err != nil {
				return true, nil, err
			}
			path := e.EvaluateApplicationContext(ctx, from, to, s, app, at)
			if path.Incomplete {
				return true, nil, nil
			}
			for _, d := range path.Decisions {
				// The default is insufficient: a future permit could override it.
				if d.Outcome != query.OutcomeDeny {
					return true, nil, nil
				}
				if !slices.Contains(by, d.Rule.ID()) {
					by = append(by, d.Rule.ID())
				}
			}
		}
	}
	return false, by, nil
}

// verifyBlock applies the changes to a copy and checks that the space is
// denied on every zone pair.
func (p *Planner) verifyBlock(ctx context.Context, changes []Change, s traffic.Space, intent Intent, at time.Time) error {
	cfg := p.fw.Config()
	if err := applyChanges(cfg, changes); err != nil {
		return err
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		return err
	}
	if p.selectorWidensIPv4(s) {
		return fmt.Errorf("%w: the block would also match IPv4 traffic outside the request", ErrOutsideIntent)
	}
	open, _, err := blocked(ctx, fw, s, at, intent)
	if err != nil {
		return err
	}
	if open {
		return ErrNotBlocked
	}
	return checkBlockAliases(ctx, p.fw, s, intent, at)
}

// zoneNames are the firewall's zones; a firewall without zones is
// evaluated on one unnamed pair.
func zoneNames(fw *firemon.Firewall) []string {
	var out []string
	for _, z := range fw.Zones() {
		out = append(out, z.Name)
	}
	if len(out) == 0 {
		return []string{""}
	}
	return out
}
