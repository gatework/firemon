package workflow

import (
	"testing"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/query"
)

func TestObservedPolicyRequiresCompleteEvidence(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		policy   *query.Result
		nat      string
		issue    ObservationIssue
		verified bool
	}{
		{nil, "", NoPath, false},
		{&query.Result{Verdict: query.VerdictAllowed}, "unresolved", NATPending, false},
		{&query.Result{Verdict: query.VerdictAllowed, UnknownZones: []string{"edge"}}, "", UnknownZones, false},
		{&query.Result{Verdict: query.VerdictAllowed, Incomplete: true}, "", Incomplete, false},
		{&query.Result{Verdict: query.VerdictAllowed, ZonesNeeded: true}, "", Unplaced, false},
		{&query.Result{Verdict: query.VerdictAllowed}, "", PolicyDecision, true},
	} {
		got := observedPolicy("lab", design.Intent{Strict: true}, tc.policy, tc.nat)
		if got.Issue != tc.issue || got.Verified != tc.verified {
			t.Errorf("%s: got %+v", tc.issue, got)
		}
	}
}
