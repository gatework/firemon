package design

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// ErrPlanChanged reports that the baseline, intended scope or resulting
// configuration differs from what the planner verified.
var ErrPlanChanged = errors.New("design: plan differs from its verified scope")

// planPart binds the result of one planning operation to its baseline and
// request. A later part may rely on objects or rules created by an earlier one.
type planPart struct {
	at             time.Time
	groupThreshold int
	intent         Intent
	before, after  string
	verified       bool
	nat            *NATIntent
	addedNAT       string
	staticBefore   *firemon.Firewall
	block          *traffic.Space
}

type accessProof struct {
	intent Intent
	opened []need
	full   bool
}

func (p *Plan) recordPart(planner *Planner, in Intent, at time.Time) error {
	fw := planner.fw
	claim := planPart{at: at, groupThreshold: planner.threshold, intent: cloneIntent(in), before: fw.Fingerprint(), after: fw.Fingerprint(), verified: p.Verified}
	if p.Verified && p.NAT != nil && (p.NAT.Status == NATStatusAdded || p.NAT.Status == NATStatusSatisfied) {
		nat := *in.NAT
		// Keep the address chosen during planning, including an automatically
		// reused address. A later lookup must prove that same translation.
		if p.NAT.Address != "" {
			addr, err := netip.ParseAddr(p.NAT.Address)
			if err != nil {
				return fmt.Errorf("design: recorded NAT address: %w", err)
			}
			nat.Address = addr
		}
		claim.nat = &nat
		claim.addedNAT = p.NAT.Rule
		if nat.Mode == NATModeStatic && p.NAT.Status == NATStatusAdded {
			claim.staticBefore = fw
		}
	}
	if len(p.Changes) > 0 {
		claim.after = ""
		if p.Verified {
			after, err := p.ApplyTo(fw)
			if err != nil {
				return err
			}
			claim.after = after.Fingerprint()
		}
	}
	p.parts = []planPart{claim}
	return nil
}

// Step is one original planning request in a reviewed device change.
// At fixes schedule creation and date-based names during replay.
type Step struct {
	Intent Intent    `json:"intent"`
	At     time.Time `json:"at"`
	Block  bool      `json:"block,omitempty"`
	// GroupThreshold fixes how the reviewed commands group object references.
	GroupThreshold int `json:"group_threshold,omitempty"`
}

// ExpectedFingerprint identifies the verified result, or is empty without a complete proof.
func (p *Plan) ExpectedFingerprint() string {
	if p == nil || !p.Verified {
		return ""
	}
	if p.cleanup != nil {
		return p.cleanup.expected
	}
	if len(p.parts) == 0 {
		return ""
	}
	return p.parts[len(p.parts)-1].after
}

// Steps returns the ordered, independently owned requests verified by the planner.
func (p *Plan) Steps() []Step {
	steps := make([]Step, len(p.parts))
	for i, part := range p.parts {
		steps[i] = Step{Intent: cloneIntent(part.intent), At: part.at, Block: part.block != nil, GroupThreshold: part.groupThreshold}
	}
	return steps
}

// ReviewedIntents returns the per-hop access requests with any selected NAT
// address fixed, so later observations can be checked against the approved mapping.
func (p *Plan) ReviewedIntents() []Intent {
	if p == nil {
		return nil
	}
	out := make([]Intent, len(p.parts))
	for i, part := range p.parts {
		out[i] = cloneIntent(part.intent)
		if part.nat != nil {
			nat := *part.nat
			out[i].NAT = &nat
		}
	}
	return out
}

func cloneIntent(in Intent) Intent {
	in.Users = slices.Clone(in.Users)
	in.URLCategories = slices.Clone(in.URLCategories)
	in.Applications = slices.Clone(in.Applications)
	in.DstDomains = slices.Clone(in.DstDomains)
	if in.NAT != nil {
		nat := *in.NAT
		in.NAT = &nat
	}
	return in
}

func sameIntent(a, b Intent) bool {
	if a.NAT != nil && b.NAT != nil {
		if *a.NAT != *b.NAT {
			return false
		}
	} else if a.NAT != b.NAT {
		return false
	}
	return a.Src.Equal(b.Src) && a.Dst.Equal(b.Dst) && a.Service.Equal(b.Service) &&
		a.FromZone == b.FromZone && a.ToZone == b.ToZone && a.VirtualRouter == b.VirtualRouter && a.IngressInterface == b.IngressInterface &&
		a.Name == b.Name && a.Description == b.Description && a.Schedule == b.Schedule &&
		a.Override == b.Override && a.OverrideNAT == b.OverrideNAT && a.NoLog == b.NoLog && a.LogSetting == b.LogSetting &&
		a.Until.Equal(b.Until) && a.Strict == b.Strict && slices.Equal(a.Users, b.Users) && slices.Equal(a.URLCategories, b.URLCategories) &&
		slices.Equal(a.DstDomains, b.DstDomains) && slices.Equal(a.Applications, b.Applications)
}

// VerifyParts replays a combined access plan from the original firewall and
// checks every supplied part on the final configuration, including NAT and time
// restrictions. Independent verified changes can coexist with reported gaps.
func VerifyParts(fw *firemon.Firewall, plan *Plan, parts []Intent, at time.Time) error {
	return VerifyPartsContext(context.Background(), fw, plan, parts, at)
}

// VerifyPartsContext verifies every recorded part with cancellation.
func VerifyPartsContext(ctx context.Context, fw *firemon.Firewall, plan *Plan, parts []Intent, at time.Time) error {
	if plan == nil {
		return ErrPlanChanged
	}
	err := plan.verifyParts(ctx, fw, parts, at)
	plan.Verified = err == nil
	plan.VerifyError = ""
	if err != nil {
		plan.VerifyError = err.Error()
	}
	return err
}

func (p *Plan) verifyParts(ctx context.Context, fw *firemon.Firewall, parts []Intent, at time.Time) error {
	if len(parts) != len(p.parts) {
		return fmt.Errorf("%w: different number of request parts", ErrPlanChanged)
	}
	for i, in := range parts {
		if !sameIntent(in, p.parts[i].intent) {
			return fmt.Errorf("%w: request part %d", ErrPlanChanged, i+1)
		}
	}
	return p.VerifyBeforeContext(ctx, fw, at)
}

// VerifyBefore checks the immutable scopes and planned result against a fresh
// baseline. It is safe to call concurrently and does not alter the plan.
func (p *Plan) VerifyBefore(fw *firemon.Firewall, at time.Time) error {
	return p.VerifyBeforeContext(context.Background(), fw, at)
}

// VerifyBeforeContext checks the plan against fw and supports cancellation of cleanup proofs.
func (p *Plan) VerifyBeforeContext(ctx context.Context, fw *firemon.Firewall, at time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.Kind == PlanKindCleanup && p.cleanup != nil && fw.Fingerprint() == p.Baseline {
		after, err := p.ApplyTo(fw)
		if err != nil {
			return err
		}
		if err := p.VerifyResultContext(ctx, after, at); err != nil {
			return err
		}
		return p.cleanup.verify(ctx, fw, after, at)
	}
	if p.Kind != PlanKindAccess || len(p.parts) == 0 || p.Baseline != fw.Fingerprint() || !sameIntent(p.Intent, p.parts[0].intent) {
		return ErrPlanChanged
	}
	next := p.Baseline
	for _, part := range p.parts {
		if !part.verified || part.before != next || part.after == "" {
			return fmt.Errorf("%w: request parts have different baselines", ErrPlanChanged)
		}
		next = part.after
	}
	after, err := p.ApplyTo(fw)
	if err != nil {
		return err
	}
	return p.VerifyResultContext(ctx, after, at)
}

// VerifyResult checks the observed final configuration and each proved scope.
func (p *Plan) VerifyResult(after *firemon.Firewall, at time.Time) error {
	return p.VerifyResultContext(context.Background(), after, at)
}

// VerifyResultContext checks the observed configuration, stopping between policy proofs on cancellation.
func (p *Plan) VerifyResultContext(ctx context.Context, after *firemon.Firewall, at time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.Kind == PlanKindCleanup && p.cleanup != nil {
		if after.Fingerprint() != p.cleanup.expected {
			return ErrPlanChanged
		}
		return nil
	}
	if len(p.parts) == 0 || after.Fingerprint() != p.parts[len(p.parts)-1].after {
		return ErrPlanChanged
	}
	planner := New(after, Options{Now: func() time.Time { return at }})
	for _, claim := range p.access {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := planner.verifyAccess(after, claim, at); err != nil {
			return err
		}
	}
	for _, part := range p.parts {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := part.verifyResult(ctx, planner, at); err != nil {
			return err
		}
	}
	return ctx.Err()
}

func (part planPart) verifyResult(ctx context.Context, p *Planner, at time.Time) error {
	if !part.intent.Until.IsZero() && !at.Before(part.intent.Until) {
		return fmt.Errorf("%w: access expired", ErrPlanChanged)
	}
	if part.block != nil {
		open, _, err := blocked(ctx, p.fw, *part.block, at, part.intent)
		if err != nil {
			return err
		}
		if open {
			return ErrNotBlocked
		}
	}
	if part.nat != nil {
		return part.verifyNAT(p, at)
	}
	return nil
}

func (part planPart) verifyNAT(p *Planner, at time.Time) error {
	in := part.intent
	in.NAT = part.nat
	out, _, _ := p.planNAT(in, at)
	if out.Status != NATStatusSatisfied {
		return fmt.Errorf("%w: NAT %s", ErrPlanChanged, out.Status)
	}
	if part.addedNAT == "" {
		return nil
	}
	n := natPlan{intent: in, req: in.Request(at), postRouting: p.fw.Semantics().NATOrder != firemon.NATOrderSingle}
	n.req.VirtualRouter = cmp.Or(n.req.VirtualRouter, p.fw.Semantics().DefaultVirtualRouter)
	if in.NAT.Mode != NATModeSource {
		n.public = host(in.NAT.Address)
		n.req.Dst = n.public
		svc, err := publishedService(in.Service, in.NAT.Port)
		if err != nil {
			return err
		}
		n.req.Service = svc
	}
	return n.verifyMappingScope(part.staticBefore, p.fw, part.addedNAT, at)
}

type cleanupProof struct {
	findings []string
	at       time.Time
	expected string
	verify   func(context.Context, *firemon.Firewall, *firemon.Firewall, time.Time) error
}

// CleanupSelection returns the finding IDs and observation time used to reproduce a cleanup.
func (p *Plan) CleanupSelection() ([]string, time.Time) {
	if p.cleanup == nil {
		return nil, time.Time{}
	}
	return slices.Clone(p.cleanup.findings), p.cleanup.at
}

// NewCleanupPlan verifies cleanup changes and binds the result to both the
// expected configuration and the policy comparison used by convergence.
func NewCleanupPlan(fw *firemon.Firewall, changes []Change, at time.Time, verify func(before, after *firemon.Firewall, at time.Time) error, findings ...string) (*Plan, error) {
	if verify == nil {
		return nil, fmt.Errorf("%w: missing cleanup verification", ErrPlanChanged)
	}
	return NewCleanupPlanContext(context.Background(), fw, changes, at, func(_ context.Context, before, after *firemon.Firewall, at time.Time) error {
		return verify(before, after, at)
	}, findings...)
}

// NewCleanupPlanContext checks the initial cleanup with ctx. Subsequent baseline
// checks pass the context of the new operation to the retained comparison.
func NewCleanupPlanContext(ctx context.Context, fw *firemon.Firewall, changes []Change, at time.Time, verify func(context.Context, *firemon.Firewall, *firemon.Firewall, time.Time) error, findings ...string) (*Plan, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p := &Plan{Kind: PlanKindCleanup, Baseline: fw.Fingerprint(), VirtualSystem: fw.VirtualSystem(), Status: StatusChange, Changes: changes}
	if verify == nil {
		return nil, fmt.Errorf("%w: missing cleanup verification", ErrPlanChanged)
	}
	if len(changes) == 0 {
		p.Status, p.Verified = StatusNoChange, true
		return p, nil
	}
	// A failed proof is part of the plan, not an error: the plan is
	// returned unverified with the reason.
	after, err := p.ApplyTo(fw)
	if err == nil {
		err = verify(ctx, fw, after, at)
	}
	if cancelErr := ctx.Err(); cancelErr != nil {
		return nil, cancelErr
	}
	if err == nil {
		p.cleanup = &cleanupProof{findings: slices.Clone(findings), at: at, expected: after.Fingerprint(), verify: verify}
	}
	p.Verified, p.VerifyError = err == nil, errorText(err)
	return p, nil
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
