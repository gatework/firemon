package design

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/gatework/firemon"
)

type cleanupProof struct {
	findings           []string
	at                 time.Time
	baseline, expected string
	verify             func(context.Context, *firemon.Firewall, *firemon.Firewall, time.Time) error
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
	p := &Plan{Kind: PlanKindCleanup, Baseline: fw.Fingerprint(), VirtualSystem: fw.VirtualSystem(), Status: StatusChange, Changes: cloneChanges(changes)}
	if gaps := fw.EvaluationGaps(); len(gaps) > 0 {
		p.Status, p.Changes, p.VerifyError = StatusIndeterminate, nil, gaps[0].Reason
		return p, nil
	}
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
		p.approved, err = snapshotChanges(p.Changes)
		if err != nil {
			return nil, err
		}
		p.cleanup = &cleanupProof{findings: slices.Clone(findings), at: at, baseline: fw.Fingerprint(), expected: after.Fingerprint(), verify: verify}
	}
	p.Verified, p.VerifyError = err == nil, errorText(err)
	return p, nil
}
