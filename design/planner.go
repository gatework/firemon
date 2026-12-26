package design

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// ErrUnverifiable reports that no candidate change passed verification.
var ErrUnverifiable = errors.New("design: no verifiable change")

// Planner designs plans for one firewall. It is safe for concurrent use.
type Planner struct {
	fw        *firemon.Firewall
	naming    Naming
	now       func() time.Time
	threshold int
	caps      firemon.Capabilities
}

// New returns a planner for fw.
func New(fw *firemon.Firewall, opts Options) *Planner {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	threshold := opts.GroupThreshold
	if threshold == 0 {
		threshold = DefaultGroupThreshold
	}
	return &Planner{fw: fw, naming: opts.Naming.withDefaults(), now: now, threshold: threshold, caps: opts.Capabilities}
}

// Plan designs the changes that permit intent and, when it asks for one,
// translate it. The NAT part comes first: access is then designed on the
// configuration with the NAT change, for the traffic as it arrives.
func (p *Planner) Plan(intent Intent) (*Plan, error) {
	return p.PlanContext(context.Background(), intent)
}

// PlanContext designs an access change, checking cancellation between candidate proofs.
func (p *Planner) PlanContext(ctx context.Context, intent Intent) (*Plan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	intent = cloneIntent(intent)
	at := p.now()
	frozen := *p
	frozen.now = func() time.Time { return at }
	plan, err := frozen.plan(ctx, intent)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	plan.Intent = cloneIntent(intent)
	plan.VirtualSystem = p.fw.VirtualSystem()
	if err := plan.recordPart(p, intent, at); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return plan, nil
}

func (p *Planner) plan(ctx context.Context, intent Intent) (*Plan, error) {
	if gaps := p.fw.EvaluationGaps(); len(gaps) > 0 {
		return p.unsettled(intent, gaps[0].Reason), nil
	}
	if why := p.normalizeExpiry(&intent, p.now()); why != "" {
		return p.unsettled(intent, why), nil
	}
	if intent.NAT == nil || intent.NAT.Mode == NATModeUnset {
		return p.planAccess(ctx, intent, traffic.Space{})
	}
	if len(intent.Applications)+len(intent.DstDomains)+len(intent.Users)+len(intent.URLCategories) != 0 {
		return p.unsettled(intent, "cannot prove NAT for this conditional request"), nil
	}
	at := p.now()
	out, changes, access := p.planNAT(ctx, intent, at)
	plan := &Plan{Kind: PlanKindAccess, Intent: intent, Baseline: p.fw.Fingerprint(), NAT: &out}
	switch out.Status {
	case NATStatusNeedsAddress, NATStatusIndeterminate:
		plan.Status = StatusIndeterminate
		plan.Unknown = append(plan.Unknown, "NAT: "+out.Reason)
		return plan, nil
	case NATStatusConflict:
		plan.Status = StatusConflict
		return plan, nil
	case NATStatusSatisfied:
		ap, err := p.planAccess(ctx, access, intent.Request(at).Space())
		if err != nil {
			return nil, err
		}
		ap.Intent, ap.NAT = intent, &out
		return ap, nil
	case NATStatusAdded, NATStatusUnset:
	}
	cfg := p.fw.Config()
	if err := applyChanges(cfg, changes); err != nil {
		return nil, err
	}
	withNAT, err := firemon.Compile(cfg)
	if err != nil {
		return nil, err
	}
	sub := &Planner{fw: withNAT, naming: p.naming, now: func() time.Time { return at }, threshold: p.threshold, caps: p.caps}
	ap, err := sub.planAccess(ctx, access, intent.Request(at).Space())
	if err != nil {
		return nil, err
	}
	ap.Intent, ap.Baseline, ap.NAT = intent, plan.Baseline, &out
	if !ap.Verified || ap.Status != StatusChange && ap.Status != StatusNoChange {
		// A new publication is inseparable from its access proof. Even a
		// render-only caller must not get a standalone mapping on failure.
		ap.Changes, ap.Verified, ap.access = nil, false, nil
		ap.NAT.Status, ap.NAT.Reason = NATStatusIndeterminate, "the proposed mapping has no complete access proof"
		return ap, nil
	}
	ap.Changes = append(changes, ap.Changes...)
	if ap.Status == StatusNoChange {
		ap.Status = StatusChange
	}
	return ap, nil
}

// planAccess designs the security rule changes that permit intent.
func (p *Planner) planAccess(ctx context.Context, intent Intent, backend traffic.Space) (*Plan, error) {
	at := p.now()
	intent, until, err := p.temporary(intent, at)
	if err != nil {
		return p.unsettled(intent, err.Error()), nil
	}
	res, err := p.engine(p.fw, intent).QueryContext(ctx, intent.proofRequest(at))
	if err != nil {
		return nil, err
	}
	plan := &Plan{Kind: PlanKindAccess, Intent: intent, Baseline: p.fw.Fingerprint()}
	if len(res.UnknownZones) > 0 {
		return p.unsettled(intent, "unknown security zone: "+strings.Join(res.UnknownZones, ", ")), nil
	}
	if res.Incomplete {
		return p.unsettled(intent, "the evaluation budget did not cover the entire request"), nil
	}
	if len(res.UnlocatedDomains) > 0 {
		return p.unsettled(intent, "no path for destination domain: "+strings.Join(res.UnlocatedDomains, ", ")), nil
	}
	if res.Verdict == query.VerdictAllowed {
		plan.Status, plan.Verified = StatusNoChange, true
		plan.access = []accessProof{{intent: cloneIntent(intent), full: true}}
		return plan, nil
	}
	if why := p.selectorLimit(intent); why != "" {
		return p.unsettled(intent, why), nil
	}
	needs := p.needs(res, intent, plan)
	for i := range needs {
		needs[i].original = needs[i].original.Add(backend)
	}
	if len(needs) == 0 {
		// Nothing can be opened: no change is proved to permit the intent.
		plan.Status = p.blockedStatus(plan)
		return plan, nil
	}
	cat := p.catalog()
	// Every trial is verified with the catalog's changes: the schedule a
	// temporary access creates goes first.
	cat.created = append(cat.created, until...)
	var ruleChanges []Change
	var opened []accessGap
	for _, n := range needs {
		changes, err := p.open(ctx, n, intent, cat, at, plan)
		if cancelErr := ctx.Err(); cancelErr != nil {
			return nil, cancelErr
		}
		if err != nil {
			// One zone pair that cannot be opened safely does not hide the
			// plan for the others.
			plan.Unknown = append(plan.Unknown, n.from+" -> "+n.to+": "+err.Error())
			continue
		}
		ruleChanges = append(ruleChanges, changes...)
		opened = append(opened, n)
		plan.recordRuleEffects(p.fw, n, changes)
	}
	plan.Status = StatusChange
	if len(plan.Conflicts) > 0 || len(plan.Unknown) > 0 {
		plan.Status = p.blockedStatus(plan)
	}
	if len(ruleChanges) > 0 {
		plan.Changes = slices.Concat(cat.created, ruleChanges)
		after, err := p.verify(ctx, plan.Changes, intent, opened, at)
		plan.Verified, plan.VerifyError = err == nil, errorText(err)
		if plan.Verified {
			plan.access = []accessProof{{intent: cloneIntent(intent), opened: opened, full: plan.Status == StatusChange, after: after}}
		}
	}
	return plan, nil
}

func (p *Planner) unsettled(intent Intent, why string) *Plan {
	return &Plan{Kind: PlanKindAccess, Intent: intent, Baseline: p.fw.Fingerprint(), Status: StatusIndeterminate, Unknown: []string{why}, VerifyError: why}
}

// selectorLimit identifies selectors for which this planner cannot prove
// that every packet outside the requested scope keeps its decision.
func (p *Planner) selectorLimit(intent Intent) string {
	switch {
	case len(intent.DstDomains) > 0:
		return "a change matching a destination domain needs review"
	case len(intent.Users) > 0 || len(intent.URLCategories) > 0:
		return "a change matching a user or URL category needs review"
	case len(intent.Applications) > 1:
		return "a change matching multiple application targets needs review"
	case len(intent.Applications) == 1:
		app := intent.Applications[0]
		if _, group := p.fw.ApplicationGroupMembers(app); group {
			return "a change matching an application group needs review"
		}
		if _, ok := p.fw.ApplicationPorts(app); !ok || strings.TrimSpace(app) == "" || strings.EqualFold(app, "any") {
			return "the target has no verifiable application signature for " + app
		}
	}
	return ""
}
func (p *Planner) blockedStatus(plan *Plan) Status {
	if len(plan.Unknown) > 0 {
		return StatusIndeterminate
	}
	return StatusConflict
}
