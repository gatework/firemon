package access_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func analyzerIntent(t *testing.T) design.Intent {
	t.Helper()
	src, err := traffic.ParseAddressSet("10.1.0.4")
	if err != nil {
		t.Fatal(err)
	}
	dst, err := traffic.ParseAddressSet("198.51.100.8")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := traffic.ParseServiceSet("tcp/443")
	if err != nil {
		t.Fatal(err)
	}
	return design.Intent{Src: src, Dst: dst, Service: svc, Name: "REQ", Override: true}
}

func TestAnalyzerSharesBudgetBetweenPlacementAndProof(t *testing.T) {
	t.Parallel()
	fw := site(rule("deny", firemon.ActionDeny, "lan", "wan", "", "", "https"))
	inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: fw}}, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	a := access.NewAnalyzer(inv)
	intent := analyzerIntent(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := a.Plan(ctx, intent); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled plan: %v", err)
	}
	ctx = query.WithWorkBudget(t.Context(), 1)
	proposal, err := a.Plan(ctx, intent)
	if err != nil || !proposal.NeedsReview || proposal.ReviewReason.Code != access.ScopeLimit || len(proposal.Plans) != 0 || len(proposal.Resolutions) != 1 {
		t.Fatalf("budget did not hold the request: %+v, %v", proposal, err)
	}
	scope := proposal.Resolutions[0]
	if scope.Strategy != access.ReviewNeeded || scope.Src != intent.Src.String() || scope.Dst != intent.Dst.String() || scope.Service != intent.Service.String() {
		t.Errorf("unresolved request was not preserved: %+v", scope)
	}
}

func TestAnalyzerKeepsMemberAndTicketProofsSeparate(t *testing.T) {
	t.Parallel()
	allow := site(rule("existing", firemon.ActionPermit, "lan", "wan", "", "", "https"))
	deny := site(rule("guard", firemon.ActionDeny, "lan", "wan", "", "", "https"))
	members := []inventory.Member{
		{Name: "primary", Cluster: "pair", DeclaredRole: inventory.RoleActive, Firewall: deny},
		{Name: "standby", Cluster: "pair", DeclaredRole: inventory.RoleBackup, Firewall: allow},
		{Name: "allowed", Firewall: allow},
	}
	protected := []netip.Prefix{prefix("10.1.0.0/16")}
	inv, err := inventory.New(members, inventory.Options{Protections: []inventory.Protection{
		{Firewall: "primary", Zone: "lan", Networks: protected}, {Firewall: "allowed", Zone: "lan", Networks: protected},
	}})
	if err != nil {
		t.Fatal(err)
	}
	analyzer := access.NewAnalyzer(inv)
	intent := analyzerIntent(t)
	initial, err := analyzer.Evaluate(t.Context(), intent.Request(now))
	if err != nil || initial.Disposition != access.ChangeRequired || initial.Verdict != query.VerdictDenied || len(initial.SharedProtection) == 0 {
		t.Fatalf("shared current result: status %s, verdict %s, disposition %s, %v", initial.Status, initial.Verdict, initial.Disposition, err)
	}
	plan, err := analyzer.Plan(t.Context(), intent)
	if err != nil || plan.Disposition != access.VerifiedChange || plan.Verdict != query.VerdictDenied || len(plan.Plans) != 2 {
		t.Fatalf("shared plans: verdict %s, disposition %s, %d plans, %v", plan.Verdict, plan.Disposition, len(plan.Plans), err)
	}
	for _, member := range plan.Plans {
		switch member.Firewall {
		case "allowed":
			if member.Plan.Ready() || !access.VerifiedMemberPlan(member.Plan) {
				t.Fatal("permitting hop lacks an unchanged proof")
			}
		case "primary":
			if !member.Plan.Ready() || !slices.Equal(member.Plan.Bypassed, []string{"guard"}) {
				t.Fatal("denying primary lacks the independently verified insertion")
			}
		default:
			t.Fatalf("unexpected target %q", member.Firewall)
		}
	}
	replayed, err := inv.Applied(plan.Plans)
	if err != nil {
		t.Fatal(err)
	}
	after, err := access.NewAnalyzer(replayed).Evaluate(t.Context(), intent.Request(now))
	if err != nil || after.Verdict != query.VerdictAllowed || after.Disposition != access.NoChange {
		t.Fatalf("replayed result: %s, %s, %v", after.Verdict, after.Disposition, err)
	}
}

func TestAnalyzerPreservesCoverageGapsAndVirtualSystem(t *testing.T) {
	t.Parallel()
	fw := site(rule("guard", firemon.ActionDeny, "lan", "wan", "", "", "https"))
	intent := analyzerIntent(t)
	for _, gap := range []inventory.CoverageGap{{Member: "missing-fw", Reason: "no_member_configuration"}, {Reason: "historical_context_unavailable"}} {
		inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: fw}}, inventory.Options{CoverageGaps: []inventory.CoverageGap{gap}})
		if err != nil {
			t.Fatal(err)
		}
		result, err := access.NewAnalyzer(inv).Plan(t.Context(), intent)
		if err != nil || result.Disposition != access.ReviewRequired || len(result.Plans) != 0 || result.Verdict != query.VerdictIndeterminate ||
			len(result.Firewalls) != 1 || result.Firewalls[0].Status != access.StatusBlocked || result.Firewalls[0].Plan.Ready() {
			t.Fatalf("%s: incomplete inventory yielded %d plans and disposition %s, %v", gap.Reason, len(result.Plans), result.Disposition, err)
		}
	}
	cfg := fw.Config()
	cfg.VirtualSystem = "vsys2"
	model, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: model}}, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	result, err := access.NewAnalyzer(inv).Plan(t.Context(), intent)
	if err != nil || result.Disposition != access.ReviewRequired || len(result.Plans) != 0 || result.Verdict != query.VerdictDenied || len(result.Firewalls) != 1 || result.Firewalls[0].Plan.Ready() {
		t.Fatalf("nondefault namespace: verdict %s, disposition %s, %d plans, %v", result.Verdict, result.Disposition, len(result.Plans), err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := access.NewAnalyzer(inv).Evaluate(ctx, intent.Request(now)); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled evaluation: %v", err)
	}
}

func TestIndependentServiceTargets(t *testing.T) {
	fw := site(rule("allow-https", firemon.ActionPermit, "lan", "wan", "", "", "https"))
	calls := 0
	inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: fw}}, inventory.Options{Now: func() time.Time { calls++; return now.Add(time.Duration(calls) * time.Hour) }})
	if err != nil {
		t.Fatal(err)
	}
	a := access.NewAnalyzer(inv)
	intent := analyzerIntent(t)
	targets := []firemon.ServiceTarget{{Service: intent.Service}, {Service: traffic.PortService(traffic.ProtocolTCP, traffic.Port(22))}}
	for _, order := range [][]firemon.ServiceTarget{targets, {targets[1], targets[0]}} {
		before := calls
		result, err := a.EvaluateTargets(t.Context(), intent.Request(time.Time{}), order)
		if err != nil || result.Verdict != query.VerdictPartial || len(result.Trace.Crossings) != 1 || result.Trace.Crossings[0].Verdict != query.VerdictPartial || calls-before != 1 || result.EvaluatedAt.IsZero() {
			t.Fatalf("inconsistent union: %v, %v, %d clock reads", result.Verdict, err, calls-before)
		}
	}
	intent.Override = false
	limited := query.WithWorkBudget(t.Context(), 1)
	out, err := a.PlanTargets(limited, intent, targets)
	if err != nil || !out.NeedsReview || len(out.Plans) != 0 {
		t.Fatalf("partial proof escaped budget: %s, plans %d, %v", out.Disposition, len(out.Plans), err)
	}
}

func TestMixedTargetPartialProof(t *testing.T) {
	t.Parallel()
	// One exact HTTPS exception is blocked on the active firewall. Another
	// port remains independently eligible for a verified change.
	guard := rule("blocked", firemon.ActionDeny, "lan", "wan", "10.1.0.4/32", "198.51.100.8/32", "https")
	inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: site(guard)}}, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	in := analyzerIntent(t)
	in.Override = false
	ssh := traffic.PortService(traffic.ProtocolTCP, traffic.Port(22))
	targets := []firemon.ServiceTarget{{Service: in.Service}, {Service: ssh}}
	for _, order := range [][]firemon.ServiceTarget{targets, {targets[1], targets[0]}} {
		result, err := access.NewAnalyzer(inv).PlanTargets(t.Context(), in, order)
		if err != nil || !result.NeedsReview || result.Disposition != access.ReviewRequired || len(result.Plans) != 1 || !result.Plans[0].Plan.Ready() {
			t.Fatalf("partial proposal not isolated: reason %v, plans %d, err %v", result.ReviewReason, len(result.Plans), err)
		}
		if scopes := result.Firewalls[0].ChangeScopes; len(scopes) != 1 || scopes[0].Service != "tcp/22" || len(result.PendingScopes) != 1 || result.PendingScopes[0].Service != "tcp/443" {
			t.Fatalf("change scopes %v pending %v", scopes, result.PendingScopes)
		}
		member := result.Firewalls[0]
		member.ChangeScopes[0].Service = "tcp/443"
		scopes := member.VerifiedScopes()
		if len(scopes) != 1 || scopes[0].Service != "tcp/22" {
			t.Fatal("display label changed the verified approval")
		}
		scopes[0].Service = "tcp/443"
		if member.VerifiedScopes()[0].Service != "tcp/22" {
			t.Fatal("mutable approval scope")
		}
		member.Cluster = "other"
		if member.VerifiedScopes() != nil {
			t.Fatal("reused across clusters")
		}
		if len(result.Resolutions) != 2 {
			t.Fatalf("resolution details %v", result.Resolutions)
		}
		after, err := inv.Applied(result.Plans)
		if err != nil {
			t.Fatal(err)
		}
		observed, err := access.NewAnalyzer(after).EvaluateTargets(t.Context(), in.Request(time.Time{}), targets)
		if err != nil || observed.Verdict != query.VerdictPartial || observed.Flows[0].Status != access.FlowNeedChange || observed.Flows[1].Status != access.FlowAllowed {
			t.Fatalf("wrong post-change coverage: %s, %v", observed.Verdict, err)
		}
	}
}

func TestMixedTargetsWithholdPendingApplicationAlias(t *testing.T) {
	t.Parallel()
	inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: site()}}, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	in := analyzerIntent(t)
	out, err := access.NewAnalyzer(inv).PlanTargets(t.Context(), in, []firemon.ServiceTarget{{Service: in.Service}, {Service: in.Service, Application: "unverified-app"}})
	if err != nil || !out.NeedsReview || len(out.Plans) != 0 || len(out.Firewalls[0].ChangeScopes) != 0 {
		t.Fatalf("port-only change covered a pending application: %v, %v", out.ReviewReason, err)
	}
}

func TestMixedTargetDefaultPortsDoNotAliasPendingHTTPS(t *testing.T) {
	t.Parallel()
	guard := rule("blocked", firemon.ActionDeny, "lan", "wan", "10.1.0.4/32", "198.51.100.8/32", "https")
	cfg := site(guard).Config()
	cfg.Semantics.PortServicesOnly = true
	ping, err := traffic.ParseServiceSet("icmp/8")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Applications = firemon.ServiceBook{"ping": firemon.ServiceEntries(ping)}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: fw}}, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	in := analyzerIntent(t)
	in.Override = false
	targets := []firemon.ServiceTarget{{Service: in.Service}, {Service: ping, Application: "ping"}}
	out, err := access.NewAnalyzer(inv).PlanTargets(t.Context(), in, targets)
	if err != nil || !out.NeedsReview || len(out.PendingScopes) != 1 || out.PendingScopes[0].Service != "tcp/443" || len(out.Plans) != 1 || !out.Plans[0].Plan.Ready() {
		t.Fatalf("pending %v, plans %d, err %v", out.PendingScopes, len(out.Plans), err)
	}
}
