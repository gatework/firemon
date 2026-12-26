package access_test

import (
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
)

func TestSingleTargetObservation(t *testing.T) {
	t.Parallel()
	calls := 0
	clock := func() time.Time {
		calls++
		return now.Add(time.Duration(calls) * time.Minute)
	}
	fw := site(rule("guard", firemon.ActionDeny, "lan", "wan", "", "", "https"))
	inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: fw}}, inventory.Options{Now: clock})
	if err != nil {
		t.Fatal(err)
	}
	a := access.NewAnalyzer(inv)
	in := analyzerIntent(t)
	p, err := a.Plan(t.Context(), in)
	if err != nil || len(p.Plans) != 1 || !p.Plans[0].Plan.Ready() {
		t.Fatalf("plan: %v, %s", err, p.Disposition)
	}
	first := now.Add(time.Minute)
	if calls != 1 || !p.EvaluatedAt.Equal(first) || !p.Request.At.Equal(first) || !p.Plans[0].Plan.Steps()[0].At.Equal(first) {
		t.Errorf("clock reads %d, report %v, request %v, plan %v", calls, p.EvaluatedAt, p.Request.At, p.Plans[0].Plan.Steps()[0].At)
	}
	calls = 0
	r, err := a.EvaluateTargets(t.Context(), in.Request(now), []firemon.ServiceTarget{{Service: in.Service}})
	if err != nil || calls != 0 || !r.EvaluatedAt.Equal(now) || r.Verdict != query.VerdictDenied {
		t.Fatalf("fixed-time query: %v, reads %d, at %v", err, calls, r.EvaluatedAt)
	}
}

func TestAnalyzerOwnsOptions(t *testing.T) {
	t.Parallel()
	inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: site()}}, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	opt := access.Options{MissingConfigurations: []string{"gap"}, Resolved: map[string][]netip.Addr{"test.example": {netip.MustParseAddr("192.0.2.1")}}}
	a := access.NewAnalyzer(inv).WithOptions(opt)
	opt.MissingConfigurations[0] = "changed"
	opt.Resolved["test.example"][0] = netip.MustParseAddr("192.0.2.2")
	for range 2 {
		r, err := a.Evaluate(t.Context(), analyzerIntent(t).Request(now))
		if err != nil || len(r.MissingConfigurations) != 1 || r.MissingConfigurations[0] != "gap" || r.Request.Resolved["test.example"][0].String() != "192.0.2.1" {
			t.Fatalf("options changed: %v %v, %v", r.MissingConfigurations, r.Request.Resolved, err)
		}
		r.Request.Resolved["test.example"][0] = netip.MustParseAddr("192.0.2.3")
	}
}

func TestServiceTargetsPreserveUnplacedApplications(t *testing.T) {
	t.Parallel()
	inv, err := inventory.New(nil, inventory.Options{CoverageGaps: []inventory.CoverageGap{{Member: "missing", Reason: "missing"}}})
	if err != nil {
		t.Fatal(err)
	}
	req := analyzerIntent(t).Request(now)
	a := access.NewAnalyzer(inv).WithOptions(access.Options{FlowPage: 1})
	result, err := a.EvaluateTargets(t.Context(), req, []firemon.ServiceTarget{{Service: req.Service}, {Service: req.Service, Application: "ssh"}})
	if err != nil || result.Verdict != query.VerdictIndeterminate || len(result.Flows) != 2 || len(result.FlowMatrix.Items) != 2 {
		t.Fatalf("unplaced targets: %v, %v", result.Verdict, err)
	}
	if len(result.CoverageGaps) != 1 {
		t.Errorf("duplicated coverage gaps: %d", len(result.CoverageGaps))
	}
	for _, row := range []access.Flow{result.Flows[1], result.FlowMatrix.Items[1]} {
		if !row.ExplicitApplications || len(row.Applications) != 1 || row.Applications[0] != "ssh" {
			t.Errorf("lost application: %+v", row)
		}
	}
}
