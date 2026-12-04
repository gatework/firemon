package cli

import (
	"io"
	"strings"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/report"
	"github.com/gatework/firemon/traffic"
)

func TestModelOnlyPolicyEvidence(t *testing.T) {
	t.Parallel()
	f := report.Firewall{
		Status:    report.StatusFullMatch,
		Rules:     []report.RuleDetail{{Rule: "42", Position: 1, Action: firemon.ActionPermit, From: []string{"trust"}}},
		Permitted: []report.Hit{{Rule: "42"}},
	}
	for _, detail := range []bool{false, true} {
		var out strings.Builder
		printDeviceWorkflow(&printer{w: &out}, f, reportView{detail: detail})
		text := out.String()
		if !strings.Contains(text, "原文") || strings.Contains(text, "rule id 42") || strings.Contains(text, "set rulebase ") {
			t.Fatalf("detail=%t: missing source must be disclosed: %s", detail, text)
		}
		if strings.Contains(text, "区域：trust") != detail {
			t.Errorf("detail=%t: missing source should direct the operator to the parsed evidence: %s", detail, text)
		}
	}
}

func TestFullMatchCannotCertifyUnverifiedChanges(t *testing.T) {
	t.Parallel()
	f := report.Firewall{Status: report.StatusFullMatch, Plan: &design.Plan{
		Kind: design.PlanKindAccess, Status: design.StatusChange, Changes: []design.Change{design.AddRule{}},
	}}
	rep := report.Report{Status: report.StatusFullMatch, Firewalls: []report.Firewall{f}}
	got := newSearchReport(rep, true)
	if !got.NeedsReview || got.Disposition != "review_required" || got.ReviewReason == "" {
		t.Fatalf("uncertified change with a current permit: %+v", got)
	}
	if err := attachScripts(&rep, nil); err != nil || len(rep.Firewalls[0].Scripts) != 0 {
		t.Fatalf("uncertified change rendered: %v, %v", rep.Firewalls[0].Scripts, err)
	}
}

func TestPagedViewsKeepWholeTicketDisposition(t *testing.T) {
	t.Parallel()
	selected := report.Flow{Src: "10.0.0.8", Dst: "192.0.2.20", Service: "tcp/443", Status: report.FlowAllowed}
	missing := report.AccessScope{Src: "10.0.0.9", Dst: "192.0.2.30", Service: "tcp/443", Reason: "流量路径未定位"}
	r := searchReport{Report: report.Report{
		Flows:         []report.Flow{selected, {Src: missing.Src, Dst: missing.Dst, Service: missing.Service, Status: report.FlowUnlocated}},
		FlowMatrix:    &report.FlowMatrix{Page: 2, Pages: 2, Pairs: 12, First: 12, Items: []report.Flow{selected}},
		PendingScopes: []report.AccessScope{missing},
	}, Disposition: "review_required", NeedsReview: true, ReviewReason: missing.Reason}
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
	r := searchReport{Report: report.Report{
		FlowMatrix: &report.FlowMatrix{Page: 2, Pages: 1, Pairs: 1},
		Firewalls:  []report.Firewall{{Firewall: "edge", Status: report.StatusBlocked, Blocked: []report.Hit{{Rule: "id", Traffic: "OFF_PAGE_ACCESS_ROW"}}, FlowCounts: report.FlowCounts{NeedChange: 1}}},
	}, Disposition: "review_required", NeedsReview: true}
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
		flows := report.Flows(tr, nil, []traffic.AddressSet{src}, []traffic.AddressSet{dst}, full)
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
	f := report.Firewall{Planned: []report.PlannedRule{{
		Kind: "add", Before: "20", Anchor: &report.RuleDetail{
			Rule: "20", Name: "anchor", Position: 2, Action: firemon.ActionDeny,
			ConfigLines: []string{"rule id 20", "  action deny", "exit"},
		},
	}}}
	for _, markdown := range []bool{false, true} {
		var out strings.Builder
		printExistingRules(&printer{w: &out}, f, reportView{markdown: markdown})
		body := out.String()
		if !strings.Contains(body, "插入位置参照策略（原配置）") || !strings.Contains(body, "rule id 20") ||
			strings.Contains(body, "本次命中流量") {
			t.Errorf("anchor-only rule must keep its original and omit matched traffic: %s", body)
		}
	}
}
