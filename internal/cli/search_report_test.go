package cli

import (
	"io"
	"strings"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func TestModelOnlyPolicyEvidence(t *testing.T) {
	t.Parallel()
	f := access.ClusterAssessment{
		Status:    access.StatusFullMatch,
		Rules:     []access.RuleDetail{{RuleID: "42", RuleNumber: 1, Action: firemon.ActionPermit, From: []string{"trust"}}},
		Permitted: []access.Hit{{RuleID: "42"}},
	}
	for _, detail := range []bool{false, true} {
		var out strings.Builder
		printDeviceWorkflow(&printer{w: &out}, f, reportView{detail: detail})
		text := out.String()
		if !strings.Contains(text, "原文") || strings.Contains(text, "rule id 42") || strings.Contains(text, "set rulebase ") {
			t.Fatalf("detail=%t: missing source must be disclosed: %s", detail, text)
		}
		if !strings.Contains(text, "区域：trust") {
			t.Errorf("detail=%t: missing source should direct the operator to the parsed evidence: %s", detail, text)
		}
	}
}

func TestFullMatchCannotCertifyUnverifiedChanges(t *testing.T) {
	t.Parallel()
	f := access.ClusterAssessment{Status: access.StatusFullMatch, Plan: &design.Plan{
		Kind: design.PlanKindAccess, Status: design.StatusChange, Changes: []design.Change{design.AddRule{}},
	}}
	rep := access.Assessment{Status: access.StatusFullMatch, Firewalls: []access.ClusterAssessment{f}}
	if issue := f.ReviewIssue(true); issue.Code != access.MissingPlan {
		t.Fatalf("uncertified change with a current permit: %+v", issue)
	}
	if err := attachScripts(&rep, nil); err != nil || len(rep.Firewalls[0].Scripts) != 0 {
		t.Fatalf("uncertified change rendered: %v, %v", rep.Firewalls[0].Scripts, err)
	}
}

func TestPagedViewsKeepWholeTicketDisposition(t *testing.T) {
	t.Parallel()
	selected := access.Flow{Src: "10.0.0.8", Dst: "192.0.2.20", Service: "tcp/443", Status: access.FlowAllowed}
	missing := access.Scope{Src: "10.0.0.9", Dst: "192.0.2.30", Service: "tcp/443", ReviewIssue: access.ReviewIssue{Code: access.UnlocatedPath}}
	r := searchReport{Assessment: access.Assessment{
		Flows:         []access.Flow{selected, {Src: missing.Src, Dst: missing.Dst, Service: missing.Service, Status: access.FlowUnlocated}},
		FlowMatrix:    &access.FlowMatrix{Page: 2, Pages: 2, Pairs: 12, First: 12, Items: []access.Flow{selected}},
		PendingScopes: []access.Scope{missing},
		Disposition:   access.ReviewRequired, NeedsReview: true,
	}, ReviewReason: issueText(missing.ReviewIssue)}
	for _, markdown := range []bool{false, true} {
		for _, access := range []bool{false, true} {
			var out strings.Builder
			if err := printBrief(&out, r, reportView{markdown: markdown, access: access}); err != nil {
				t.Fatal(err)
			}
			body := out.String()
			for _, wanted := range []string{"需确认", "共 12 个源目组合", "第 2/2 页", "访问判定", "10.0.0.8", "192.0.2.20", "已放通"} {
				if !strings.Contains(body, wanted) {
					t.Errorf("markdown=%t access=%t: missing %q\n%s", markdown, access, wanted, body)
				}
			}
			for _, pending := range []string{"待确认范围", "10.0.0.9 → 192.0.2.30 tcp/443", "流量路径未定位"} {
				if strings.Contains(body, pending) == access {
					t.Errorf("markdown=%t access=%t: wrong visibility of %q\n%s", markdown, access, pending, body)
				}
			}
		}
	}
}

func TestDetailedEmptyFlowPage(t *testing.T) {
	t.Parallel()
	r := searchReport{Assessment: access.Assessment{
		FlowMatrix:  &access.FlowMatrix{Page: 2, Pages: 1, Pairs: 1},
		Firewalls:   []access.ClusterAssessment{{EvaluatedMember: inventory.Device{Name: "edge"}, Status: access.StatusBlocked, Blocked: []access.Hit{{RuleID: "id", Traffic: "OFF_PAGE_ACCESS_ROW"}}, FlowCounts: access.FlowCounts{NeedChange: 1}}},
		Disposition: access.ReviewRequired, NeedsReview: true,
	}}
	for _, render := range []func(io.Writer, searchReport, reportView) error{printReport, printMarkdown} {
		var out strings.Builder
		if err := render(&out, r, reportView{detail: true}); err != nil {
			t.Fatal(err)
		}
		body := out.String()
		for _, want := range []string{"第 2 页为空", "需变更 1 条流", "待确认范围"} {
			if !strings.Contains(body, want) {
				t.Errorf("missing %q in %s", want, body)
			}
		}
		for _, leaked := range []string{"OFF_PAGE_ACCESS_ROW", "--no-design"} {
			if strings.Contains(body, leaked) {
				t.Errorf("unexpected %q in %s", leaked, body)
			}
		}
	}
}

func TestMultiHopCurrentFlow(t *testing.T) {
	t.Parallel()
	src, _ := traffic.ParseAddressSet("198.51.100.9")
	dst, _ := traffic.ParseAddressSet("192.0.2.9")
	full, _ := traffic.ParseServiceSet("tcp/80,tcp/443")
	space := traffic.Space{Src: src, Dst: dst, Service: full}
	step := func(permit string) query.Path {
		allowed, _ := traffic.ParseServiceSet(permit)
		decision := func(svc traffic.ServiceSet, outcome query.Outcome) query.Decision {
			return query.Decision{Space: traffic.NewRegion(traffic.Space{Src: src, Dst: dst, Service: svc}), Outcome: outcome}
		}
		events := []query.Decision{decision(allowed, query.OutcomePermit)}
		if denied := full.Subtract(allowed); !denied.IsEmpty() {
			events = append(events, decision(denied, query.OutcomeDeny))
		}
		return query.Path{Original: space, Policy: space, Decisions: events}
	}
	for _, tc := range []struct{ first, second, want string }{
		{"tcp/80,tcp/443", "tcp/80", "部分放通、部分拒绝"},
		{"tcp/80", "tcp/80", "部分放通、部分拒绝"},
		{"tcp/443", "tcp/80", "沿途有明确拒绝"},
	} {
		tr := inventory.Trace{Crossings: []inventory.Crossing{
			{Cluster: "branch", Paths: []query.Path{step(tc.first)}},
			{Cluster: "edge", Paths: []query.Path{step(tc.second)}},
		}}
		flows := access.Flows(tr, nil, []traffic.AddressSet{src}, []traffic.AddressSet{dst}, full)
		if len(flows) != 1 {
			t.Fatalf("got %d flows, want one", len(flows))
		}
		if currentFlow(flows[0]) != tc.want {
			t.Errorf("%s → %s: got %s, want %s", tc.first, tc.second, currentFlow(flows[0]), tc.want)
		}
	}
}

func TestReferenceAnchorDoesNotClaimAMatch(t *testing.T) {
	t.Parallel()
	f := access.ClusterAssessment{Planned: []access.PlannedRule{{
		Kind: "add", Before: "20", Anchor: &access.RuleDetail{
			RuleID: "20", Name: "anchor", RuleNumber: 2, Action: firemon.ActionDeny,
			ConfigLines: []string{"rule id 20", "  action deny", "exit"},
		},
	}}}
	for _, markdown := range []bool{false, true} {
		var out strings.Builder
		printExistingRules(&printer{w: &out}, f, reportView{markdown: markdown})
		body := out.String()
		if !strings.Contains(body, "插入位置参照策略（原配置）") || !strings.Contains(body, "rule id 20") ||
			strings.Contains(body, "命中流量") {
			t.Errorf("anchor-only rule must keep its original and omit matched traffic: %s", body)
		}
	}
}

func TestConditionalRouteFirstMatch(t *testing.T) {
	f := access.ClusterAssessment{
		Rules:     []access.RuleDetail{{RuleID: "early", RuleNumber: 1}, {RuleID: "fallback", RuleNumber: 2}},
		Permitted: []access.Hit{{RuleID: "early"}, {RuleID: "fallback"}},
		Paths: []access.Path{
			{From: "inside", To: "outside", Conditions: []query.Condition{{PolicyRoute: "p/7"}}, ConditionalHits: []access.PathHit{{RuleID: "early", Traffic: "client -> target tcp/9091"}}},
			{From: "inside", To: "inet", Conditions: []query.Condition{{PolicyRoute: "p/7", Matches: true}}, ConditionalHits: []access.PathHit{{RuleID: "fallback", Earlier: []string{"intermediate"}, Traffic: "client -> target tcp/9091"}}},
		},
	}
	var out strings.Builder
	f.Paths = append(f.Paths, f.Paths[0])
	printExistingRules(&printer{w: &out}, f, reportView{})
	if strings.Count(out.String(), "候选路径") != 2 {
		t.Fatal(out.String())
	}
	for _, line := range []string{"候选路径 inside → outside，匹配顺序：early", "候选路径 inside → inet，匹配顺序：intermediate → fallback"} {
		if !strings.Contains(out.String(), line) {
			t.Errorf("missing %q in %s", line, out.String())
		}
	}
	if strings.Contains(out.String(), "命中放通策略 ·") {
		t.Error("unqualified hit on conditional route")
	}
}

func TestDomainBriefShowsPolicyAndPreservesPendingVerdict(t *testing.T) {
	const domain = "api.example.test"
	flow := access.Flow{Src: "10.0.0.9", Dst: domain, Domain: domain, Service: "tcp/443"}
	reason := "bridge：" + reviewBridge
	edge := access.ClusterAssessment{EvaluatedMember: inventory.Device{Name: "edge"}, Status: access.StatusFullMatch,
		Rules:     []access.RuleDetail{{RuleID: "31", Name: "allowed domains", Action: firemon.ActionPermit, RuleNumber: 2, ConfigLines: []string{"rule id 31", "  action permit", "  dst-addr approved", "exit"}, ObjectLines: []string{"address approved", "  host *.example.test", "exit"}, Destination: []access.Object{{Name: "approved"}}}},
		Permitted: []access.Hit{{RuleID: "31"}}, Paths: []access.Path{{Domain: domain, From: "inside", To: "outside", DomainMatches: []access.DomainMatch{{RuleID: "31", Patterns: []string{"*.example.test"}}}, ConditionalHits: []access.PathHit{{RuleID: "31", Earlier: []string{"25"}}}}},
	}
	rep := searchReport{ReviewReason: reason, Assessment: access.Assessment{Disposition: access.ReviewRequired, NeedsReview: true,
		Flows: []access.Flow{flow}, ZonesNeeded: []string{"bridge"}, Firewalls: []access.ClusterAssessment{edge},
		PendingScopes: []access.Scope{{Src: flow.Src, Dst: domain, Domain: domain, Service: flow.Service, ReviewIssue: access.ReviewIssue{Code: access.BridgeZones, Detail: "bridge"}}},
	}}
	for _, markdown := range []bool{false, true} {
		var out strings.Builder
		if err := printBrief(&out, rep, reportView{markdown: markdown}); err != nil {
			t.Fatal(err)
		}
		body := out.String()
		for _, want := range []string{"端到端待确认", "bridge", "目的 IP", domain, "tcp/443", "31", "allowed domains", "address approved", "rule id 31", "action permit", "dst-addr approved", "前没有会拦截", "第 2 条"} {
			if !strings.Contains(body, want) {
				t.Errorf("missing %q in %s", want, body)
			}
		}
		if strings.Contains(body, "候选路径") || strings.Contains(body, "待确认范围") {
			t.Fatal(body)
		}
	}
}

func TestServicePageCountsEndpointPairs(t *testing.T) {
	t.Parallel()
	rep := access.Assessment{Targets: make([]firemon.ServiceTarget, 2), FlowMatrix: &access.FlowMatrix{
		First: 65, Pairs: 65, PageSize: 64, Page: 2, Pages: 2, Items: make([]access.Flow, 2),
	}}
	r := searchReport{Assessment: rep}
	if s := r.flowSummary(); !strings.Contains(s, "本页 1 对") || !strings.Contains(s, "2 条流") {
		t.Errorf("wrong pair count: %q", s)
	}
	if first, second := flowNumber(rep, 0), flowNumber(rep, 1); first != 129 || second != 130 {
		t.Errorf("row numbers %d and %d overlap the first page", first, second)
	}
}
