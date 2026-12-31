package cli

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/patrol"
)

func TestPatrolPolicyIdentity(t *testing.T) {
	t.Parallel()
	item := patrol.Item{Identity: "edge", Subject: "FW-1", Rule: "policy.broad", Severity: "high"}
	original, other := evidence.DigestString("original"), evidence.DigestString("other")
	before := policyReview{scope: "edge", issues: map[string]map[string]evidence.Digest{"broad": {"private-A": original}}}
	for _, tc := range []struct {
		name, scope, id string
		digest          evidence.Digest
		duplicate       bool
		wantGap         string
	}{
		{"namespace replaced", "other", "private-A", original, false, "policy_scope_ambiguous"},
		{"duplicate rule", "edge", "private-A", original, true, "policy_scope_ambiguous"},
		{"semantic change", "edge", "private-A", other, false, "rule_semantics_changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			after := policyReview{scope: tc.scope, ambiguous: tc.duplicate, issues: map[string]map[string]evidence.Digest{"broad": {tc.id: tc.digest}}}
			r := patrol.Report{Before: "a", After: "b"}
			if !policyDeltas(&r, item, before, after, "broad", "过宽放通", true) || len(r.Items) != 1 || !slices.Contains(r.Gaps, tc.wantGap) || r.Items[0].Change != "incomparable" || strings.Contains(r.Items[0].Subject, "private") {
				t.Fatalf("invalid comparison: %+v", r)
			}
		})
	}
}

func TestPatrolWatchRoutingAndTime(t *testing.T) {
	t.Parallel()
	w := flowWatch{Name: "same address", Src: "192.0.2.1", Dst: "198.51.100.2", Service: "tcp/443", Expected: "allow", VR: "a", FromZone: "east", ToZone: "west", At: "2026-01-01T01:00:00+01:00"}
	req, err := w.request(time.Time{})
	if err != nil || req.VirtualRouter != "a" || !req.Strict || req.FromZone != "east" || req.ToZone != "west" || req.At.UTC().Format(time.RFC3339) != "2026-01-01T00:00:00Z" {
		t.Fatalf("unbound request: %+v %v", req, err)
	}
	other := w
	other.VR = "b"
	if err := prepareFlows([]flowWatch{w, other}, patrol.Query{}); err != nil {
		t.Fatal(err)
	}
	other.At = "yesterday"
	if _, err := other.request(time.Now()); err == nil {
		t.Fatal("unverifiable wall time")
	}
}
