package design

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
)

// ObserveAccess evaluates a reviewed intent on the current configuration for
// its remaining validity window. The result contains the ACL decisions for
// the client-facing packet. A nonempty NAT issue prevents closing the intent
// even when the ACL permits that packet; missing publication evidence can
// also leave the actual access path unknown.
func (p *Planner) ObserveAccess(ctx context.Context, intent Intent) (policy *query.Result, natIssue string, err error) {
	if err = ctx.Err(); err != nil {
		return nil, "", err
	}
	at := p.now()
	frozen := *p
	frozen.now = func() time.Time { return at }
	p = &frozen
	if why := p.normalizeExpiry(&intent, at); why != "" {
		return nil, "", errors.New(why)
	}
	if intent.Schedule != "" && !hasSchedule(p.fw, intent.Schedule) {
		return nil, "", fmt.Errorf("unknown schedule %q", intent.Schedule)
	}
	window, _, why := p.temporary(intent, at)
	if why != "" {
		return nil, "", errors.New(why)
	}
	if intent.NAT == nil || intent.NAT.Mode == NATModeUnset {
		policy, err = p.engine(p.fw, window).Query(window.Request(at))
		return policy, "", errors.Join(err, ctx.Err())
	}
	if len(intent.Applications)+len(intent.DstDomains)+len(intent.Users)+len(intent.URLCategories) != 0 {
		return nil, "cannot prove NAT for this conditional request", nil
	}
	n, policy, out := p.observeNAT(window, at)
	if out.Status != NATStatusSatisfied {
		natIssue = out.Reason
		if out.Status == NATStatusUnset {
			if conflict, taken := n.taken(); taken {
				natIssue = conflict.Reason
			} else {
				natIssue = "the observed NAT mappings do not cover the requested translation"
			}
		}
	}
	return policy, natIssue, ctx.Err()
}

// verifyAccess checks on a final configuration that an access proof still
// holds: each zone pair the plan opened permits what it opened and keeps
// its conflicts closed, and a full proof needs the whole request allowed.
// The planner must be built on after; at is the instant of the proof.
func (p *Planner) verifyAccess(after *firemon.Firewall, claim accessProof, at time.Time) error {
	res, err := p.engine(after, claim.intent).Query(claim.intent.Request(at))
	if err != nil {
		return err
	}
	if res.Incomplete {
		return fmt.Errorf("%w: incomplete evaluation", ErrPlanChanged)
	}
	if claim.full && res.Verdict != query.VerdictAllowed {
		return fmt.Errorf("%w: request is no longer fully permitted", ErrPlanChanged)
	}
	for _, n := range claim.opened {
		permitted := permittedOn(res, n.from, n.to)
		if !n.trafficToPermit.SubtractRegion(permitted).IsEmpty() {
			return fmt.Errorf("%w on %s -> %s", ErrNeedNotOpened, n.from, n.to)
		}
		for _, s := range n.conflict.Spaces() {
			if !permitted.Intersect(s).IsEmpty() {
				return fmt.Errorf("%w on %s -> %s", ErrConflictOpened, n.from, n.to)
			}
		}
	}
	return nil
}
