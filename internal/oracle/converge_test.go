package oracle_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/converge"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/oracle"
)

// convergeLoop checks each safe batch against both the original native
// configuration and the independently evaluated first-match decisions.
func convergeLoop(d device) loopResult {
	now := func() time.Time { return at }
	rep := converge.Analyze(d.fw, converge.Options{Now: now})
	var res loopResult
	for _, finding := range rep.Findings {
		if finding.Tier == converge.TierSafe {
			res.candidates++
		}
	}
	res.attempts++
	plan, err := converge.Plan(d.fw, rep, converge.Selection{}, converge.PlanOptions{Now: now, Naming: d.pl.Naming})
	switch {
	case len(d.fw.EvaluationGaps()) > 0:
		if !errors.Is(err, converge.ErrPolicyChanged) || plan != nil {
			res.failures = []string{"incomplete policy admitted a cleanup"}
		}
		res.refused++
		return res
	case errors.Is(err, converge.ErrDuplicateRuleIDs) && len(rep.DuplicateRuleIDs) > 0 && plan == nil:
		res.refused++
		return res
	case err != nil:
		res.failures = []string{err.Error()}
		return res
	case len(plan.Changes) == 0:
		if res.candidates != 0 || plan.Status != design.StatusNoChange || !plan.Verified || !d.refusedBySeal(plan) {
			res.failures = []string{"unexpected empty cleanup"}
		}
		res.unchanged++
		return res
	}
	if !plan.Ready() {
		if !unresolvedSchedule(d, plan) {
			res.failures = []string{"unexpected or executable unverified cleanup"}
			return res
		}
		res.review++
		return res
	}
	after, err := replayChange(d, plan, &res)
	if err != nil {
		res.failures = []string{err.Error()}
		return res
	}
	zones := zoneNames(d.fw)
	for _, r := range d.fw.Rules() {
		if r.Ignored() {
			continue
		}
		for _, p := range boundaryPackets(r, zones) {
			res.packets++
			if !sameTreatment(oracle.Decide(d.fw, p, at), oracle.Decide(after, p, at)) {
				res.failures = []string{"cleanup changed a boundary decision"}
				return res
			}
		}
	}
	return res
}

// A schedule whose time zone is unknown can prevent the batch proof even
// when each candidate looked safe. Reproduce that failure independently.
// Other failed proofs (including a changed policy) remain test failures.
func unresolvedSchedule(d device, p *design.Plan) bool {
	if p.Status != design.StatusChange || p.Verified || !d.fw.TimeZoneFallback() || p.ExpectedFingerprint() != "" ||
		!errors.Is(p.VerifyBefore(d.fw, at), design.ErrPlanChanged) || !d.refusedBySeal(p) {
		return false
	}
	_, err := d.fw.PolicyTimes(at, "", d.fw.Rules())
	return errors.Is(err, firemon.ErrScheduleProof) && strings.HasSuffix(p.VerifyError, ": "+err.Error())
}

// A merge may deliberately change the deciding rule ID. Compare the packet
// treatment and the ordered unresolved alternatives instead.
func sameTreatment(a, b oracle.Verdict) bool {
	if a.Action() != b.Action() || a.Settled() != b.Settled() || (a.Rule == nil) != (b.Rule == nil) {
		return false
	}
	if !slices.EqualFunc(a.Possible, b.Possible, func(a, b *firemon.SecurityRule) bool {
		return a.ID() == b.ID() && sameEffects(a, b)
	}) {
		return false
	}
	return a.Rule == nil || sameEffects(a.Rule, b.Rule)
}

func sameEffects(a, b *firemon.SecurityRule) bool {
	x, y := a.Spec(), b.Spec()
	return x.Action == y.Action && x.DenyResponse == y.DenyResponse && x.Group == y.Group && x.Log == y.Log &&
		slices.Equal(x.Handling, y.Handling) && slices.Equal(x.Inspection, y.Inspection) && slices.Equal(x.Tags, y.Tags)
}

// TestConvergeLoop_Corpus prints aggregate outcomes only.
func TestConvergeLoop_Corpus(t *testing.T) {
	t.Parallel()
	checkChangeViews(t, convergeLoop)
}

func TestCleanupMissingTimeZoneRequiresReview(t *testing.T) {
	t.Parallel()
	d := oneView(t, `set schedule window schedule-type recurring daily [ 08:00-17:59 ]
set rulebase security rules first action allow
set rulebase security rules duplicate action allow
set rulebase security rules timed schedule window
set rulebase security rules timed action deny
`)
	r := convergeLoop(d)
	if !r.record(corpusCounts{}) || r.review != 1 || r.approved != 0 || r.candidates == 0 {
		t.Fatalf("incomplete batch proof must require review: %+v", r)
	}
}
