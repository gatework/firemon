package design

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/traffic"
)

// ErrPlanChanged reports that the baseline, intended scope or resulting
// configuration differs from what the planner verified.
var ErrPlanChanged = errors.New("design: plan differs from its verified scope")

// A temporary add and delete can leave the same final fingerprint. Retain
// each operation independently of the exported changes, including its type
// because inverse changes can have identical JSON representations.
type changeSnapshot struct {
	kind reflect.Type
	data [sha256.Size]byte
}

func snapshotChanges(changes []Change) ([]changeSnapshot, error) {
	out := make([]changeSnapshot, len(changes))
	for i, ch := range changes {
		data, err := json.Marshal(ch)
		if err != nil {
			return nil, fmt.Errorf("design: record change %d: %w", i+1, err)
		}
		out[i] = changeSnapshot{kind: reflect.TypeOf(ch), data: sha256.Sum256(data)}
	}
	return out, nil
}

// planPart binds the result of one planning operation to its baseline and
// request. A later part may rely on objects or rules created by an earlier one.
type planPart struct {
	at             time.Time
	groupThreshold int
	intent         Intent
	before, after  string
	verified       bool
	status         Status
	bypassed       []string
	nat            *NATIntent
	addedNAT       string
	staticBefore   *firemon.Firewall
	block          *traffic.Space
}

type accessProof struct {
	intent Intent
	opened []accessGap
	full   bool
	after  string
}

func (p *Plan) recordPart(planner *Planner, in Intent, at time.Time) error {
	fw := planner.fw
	claim := planPart{at: at, groupThreshold: planner.threshold, intent: cloneIntent(in), before: fw.Fingerprint(), after: fw.Fingerprint(), verified: p.Verified}
	claim.status, claim.bypassed = p.Status, slices.Clone(p.Bypassed)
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
		if p.NAT.Interface != "" {
			nat.Interface = p.NAT.Interface
		}
		claim.nat = &nat
		claim.addedNAT = p.NAT.Rule
		if nat.Mode == NATModeStatic && p.NAT.Status == NATStatusAdded {
			claim.staticBefore = fw
		}
	}
	if len(p.Changes) > 0 {
		claim.after = ""
		// The final access proof already compiled these exact changes.
		// NAT can prepend changes after that proof, so replay it in full.
		if p.Verified && p.NAT == nil && len(p.access) == 1 && p.access[0].after != "" {
			claim.after = p.access[0].after
		} else if p.Verified {
			after, err := p.ApplyTo(fw)
			if err != nil {
				return err
			}
			claim.after = after.Fingerprint()
		}
	}
	if p.Verified {
		approved, err := snapshotChanges(p.Changes)
		if err != nil {
			return err
		}
		p.approved = approved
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
	if err := p.checkInputs(parts); err != nil {
		return err
	}
	return p.VerifyBeforeContext(ctx, fw, at)
}

// ValidateInputs checks that the access plan still carries the original
// operations and exactly these ordered intents. Use VerifyBeforeContext to
// replay the result against the current firewall before deployment.
func (p *Plan) ValidateInputs(parts []Intent) error {
	if p == nil || p.Kind != PlanKindAccess || !p.Verified {
		return ErrPlanChanged
	}
	if err := p.checkInputs(parts); err != nil {
		return err
	}
	return p.validateScope()
}

func (p *Plan) checkInputs(parts []Intent) error {
	if len(parts) != len(p.parts) {
		return fmt.Errorf("%w: different number of request parts", ErrPlanChanged)
	}
	for i, in := range parts {
		if !sameIntent(in, p.parts[i].intent) {
			return fmt.Errorf("%w: request part %d", ErrPlanChanged, i+1)
		}
	}
	return nil
}

// VerifyBefore checks the immutable scopes and planned result against a fresh
// baseline. It is safe to call concurrently and does not alter the plan.
func (p *Plan) VerifyBefore(fw *firemon.Firewall, at time.Time) error {
	return p.VerifyBeforeContext(context.Background(), fw, at)
}

// VerifyBeforeContext checks the plan against fw and supports cancellation of cleanup proofs.
func (p *Plan) VerifyBeforeContext(ctx context.Context, fw *firemon.Firewall, at time.Time) error {
	_, err := p.ApplyVerifiedContext(ctx, fw, at)
	return err
}

// ApplyVerifiedContext replays the recorded proof against fw and returns the
// verified result. Call Ready separately to require a complete deployable plan.
func (p *Plan) ApplyVerifiedContext(ctx context.Context, fw *firemon.Firewall, at time.Time) (*firemon.Firewall, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p == nil || fw == nil || p.Baseline != fw.Fingerprint() || p.VirtualSystem != fw.VirtualSystem() {
		return nil, ErrPlanChanged
	}
	if err := p.validateScope(); err != nil {
		return nil, err
	}
	after, err := p.ApplyTo(fw)
	if err != nil {
		return nil, err
	}
	if err := p.verifyResult(ctx, after, at); err != nil {
		return nil, err
	}
	if p.cleanup != nil {
		if err := p.cleanup.verify(ctx, fw, after, at); err != nil {
			return nil, err
		}
	}
	return after, nil
}

func (p *Plan) validateScope() error {
	current, err := snapshotChanges(p.Changes)
	if err != nil || !slices.Equal(current, p.approved) {
		return fmt.Errorf("%w: change sequence", ErrPlanChanged)
	}
	if p.cleanup != nil {
		if p.Kind != PlanKindCleanup || p.Status != StatusChange || p.Baseline != p.cleanup.baseline || len(p.parts) != 0 {
			return ErrPlanChanged
		}
		return nil
	}
	if p.Kind != PlanKindAccess || len(p.parts) == 0 || !sameIntent(p.Intent, p.parts[0].intent) {
		return ErrPlanChanged
	}
	var status Status
	var bypassed []string
	next := p.Baseline
	for _, part := range p.parts {
		if !part.verified || part.before != next || part.after == "" {
			return fmt.Errorf("%w: request parts have different baselines", ErrPlanChanged)
		}
		status = max(status, part.status)
		bypassed = appendBypassed(bypassed, part.bypassed)
		next = part.after
	}
	if status != p.Status || !slices.Equal(bypassed, p.Bypassed) {
		return fmt.Errorf("%w: changed status or bypassed deny rules", ErrPlanChanged)
	}
	return nil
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
	if p == nil || after == nil || p.VirtualSystem != after.VirtualSystem() {
		return ErrPlanChanged
	}
	if err := p.validateScope(); err != nil {
		return err
	}
	return p.verifyResult(ctx, after, at)
}

// Both callers have validated the approved operations and the baseline chain.
func (p *Plan) verifyResult(ctx context.Context, after *firemon.Firewall, at time.Time) error {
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
		if err := planner.verifyAccess(ctx, after, claim, at, p.parts); err != nil {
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
	if err := validateSchedule(p.fw, part.intent.Schedule, at); err != nil {
		return fmt.Errorf("%w: %w", ErrPlanChanged, err)
	}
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
		return part.verifyNAT(ctx, p, at)
	}
	return nil
}

func (part planPart) verifyNAT(ctx context.Context, p *Planner, at time.Time) error {
	in := part.intent
	in.NAT = part.nat
	n, _, out := p.observeNAT(ctx, in, at)
	if out.Status != NATStatusSatisfied {
		return fmt.Errorf("%w: NAT %s", ErrPlanChanged, out.Status)
	}
	if part.addedNAT == "" {
		return nil
	}
	return n.verifyMappingScope(ctx, part.staticBefore, p.fw, part.addedNAT, at)
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
