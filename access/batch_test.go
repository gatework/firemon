package access_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/traffic"
)

func batchAnalyzer(t *testing.T, cfg *firemon.Config) *access.Analyzer {
	t.Helper()
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: fw}}, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	return access.NewAnalyzer(inv)
}

func batchRow(t *testing.T, a *access.Analyzer, in design.Intent) *access.Assessment {
	t.Helper()
	p, err := a.Plan(t.Context(), in)
	if err != nil {
		t.Fatal(err)
	}
	return &p.Assessment
}

func TestReviewBatchSharedApplication(t *testing.T) {
	t.Parallel()
	a := batchAnalyzer(t, site().Config())
	in := analyzerIntent(t)
	pass := batchRow(t, a, in)
	in.Applications = []string{"unknown-app"}
	wait := batchRow(t, a, in)
	if !wait.NeedsReview || !pass.Firewalls[0].Plan.Ready() {
		t.Fatal("missing pending application or verified change")
	}
	in.Applications = nil
	in.Service = traffic.PortService(traffic.ProtocolTCP, traffic.Port(22))
	other := batchRow(t, a, in)
	rows := []*access.Assessment{wait, pass, other}
	issues, err := access.ReviewBatchContext(t.Context(), rows)
	if err != nil || len(issues) != 3 || issues[0].Code != "" || issues[1].Code != access.SharedArrival || issues[2].Code != "" {
		t.Fatalf("issues: %v, %v", issues, err)
	}
	f := &pass.Firewalls[0]
	f.Scripts, f.Candidate, f.Artifact, f.ScriptTicketLines = []design.Script{{}}, &design.Script{}, "plan.json", []int{2}
	before := pass
	held := pass.Withheld(issues[1])
	pass = &held
	rows[1] = pass
	f = &pass.Firewalls[0]
	if before.Firewalls[0].Plan == nil || before.Resolutions[0].Strategy == access.ReviewNeeded {
		t.Fatal("mutated the original approval")
	}
	if !pass.NeedsReview || pass.Disposition != access.ReviewRequired || len(pass.PendingScopes) != 1 || len(pass.Resolutions) != 1 || pass.Resolutions[0].Strategy != access.ReviewNeeded || pass.Devices[0].Designed || len(pass.Devices[0].Added) != 0 {
		t.Fatalf("retained proposal: %v, %v", pass.PendingScopes, pass.Resolutions)
	}
	if f.Plan != nil || f.Candidate != nil || len(f.Scripts)+len(f.ChangeScopes)+len(f.Planned)+len(f.Risks)+len(f.ScriptTicketLines) != 0 || f.Artifact != "" {
		t.Fatal("withheld ticket still has an actionable change")
	}
	again, err := access.ReviewBatchContext(t.Context(), rows)
	if err != nil || again[2].Code != "" {
		t.Fatalf("unrelated SSH change rejected after withdrawal: %v, %v", again, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := access.ReviewBatchContext(ctx, rows); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled batch: %v", err)
	}
}

func TestReviewBatchChecksOnlyPendingSlices(t *testing.T) {
	t.Parallel()
	guard := rule("guard", firemon.ActionDeny, "lan", "wan", "10.1.0.4/32", "198.51.100.8/32", "https")
	a := batchAnalyzer(t, site(guard).Config())
	in := analyzerIntent(t)
	in.Override = false
	ssh := traffic.PortService(traffic.ProtocolTCP, traffic.Port(22))
	partial, err := a.PlanTargets(t.Context(), in, []firemon.ServiceTarget{{Service: in.Service}, {Service: ssh}})
	if err != nil || len(partial.PendingScopes) != 1 || len(partial.Plans) != 1 {
		t.Fatalf("partial: %v, %v", partial.PendingScopes, err)
	}
	in.Service = ssh
	sameSSH := batchRow(t, a, in)
	issues, err := access.ReviewBatchContext(t.Context(), []*access.Assessment{&partial.Assessment, sameSSH})
	if err != nil || issues[0].Code != "" || issues[1].Code != "" {
		t.Fatalf("mistook a settled path for a pending one: %v, %v", issues, err)
	}
	partial.Assessment = partial.Withheld(access.ReviewIssue{Code: access.SharedArrival})
	if len(partial.PendingScopes) != 2 || partial.PendingScopes[0].Code != access.DenyConflict {
		t.Fatalf("original pending scope lost: %v", partial.PendingScopes)
	}
	issues, err = access.ReviewBatchContext(t.Context(), []*access.Assessment{&partial.Assessment, sameSSH})
	if err != nil || issues[1].Code != access.SharedArrival {
		t.Fatalf("withdrawn scope not protected: %v, %v", issues, err)
	}
}

func TestBatchProtectedPolicyAfterSNAT(t *testing.T) {
	t.Parallel()
	core := site(rule("all", firemon.ActionPermit, "lan", "wan", "", "")).Config()
	core.Semantics.NATOrder = firemon.NATOrderSingle
	core.NATRules = []firemon.NATRuleSpec{{ID: "pool", Source: inline("10.1.0.0/16"), TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: inline("203.0.113.2/32")}}}
	edge := site().Config()
	edge.Interfaces[0].Addresses = []netip.Prefix{prefix("192.0.2.1/30")}
	edge.Interfaces[1].Addresses = []netip.Prefix{prefix("203.0.113.1/30")}
	edge.Routes[0].NextHop = netip.MustParseAddr("192.0.2.2")
	var members []inventory.Member
	for _, m := range []struct {
		name string
		cfg  *firemon.Config
	}{{"core", core}, {"edge", edge}} {
		fw, err := firemon.Compile(m.cfg)
		if err != nil {
			t.Fatal(err)
		}
		members = append(members, inventory.Member{Name: m.name, Firewall: fw})
	}
	inv, err := inventory.New(members, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	a := access.NewAnalyzer(inv)
	in := analyzerIntent(t)
	in.Applications = []string{"unknown-app"}
	wait := batchRow(t, a, in)
	in.Applications = nil
	in.Src, _ = traffic.ParseAddressSet("10.1.0.5")
	alias := batchRow(t, a, in)
	in.Service = traffic.PortService(traffic.ProtocolTCP, traffic.Port(8443))
	unrelated := batchRow(t, a, in)
	if !wait.NeedsReview || alias.NeedsReview || unrelated.NeedsReview || len(alias.Firewalls) != 2 {
		t.Fatalf("fixture: %v, %v, %v", wait.PendingScopes, alias.PendingScopes, unrelated.PendingScopes)
	}
	issues, err := access.ReviewBatchContext(t.Context(), []*access.Assessment{unrelated, alias, wait})
	if err != nil || issues[0].Code != "" || issues[1].Code != access.SharedArrival || issues[1].Member != "edge" {
		t.Fatalf("did not protect translated application: %v, %v", issues, err)
	}
}

func TestBatchDistinctApplicationsSharingPort(t *testing.T) {
	t.Parallel()
	guard := rule("guard", firemon.ActionDeny, "lan", "wan", "", "", "https")
	guard.Conditions = []firemon.Condition{firemon.ApplicationCondition("ssl")}
	cfg := site(guard).Config()
	cfg.Applications = firemon.ServiceBook{"ssl": {firemon.PortEntry(6, traffic.Port(443))}, "api": {firemon.PortEntry(6, traffic.Port(443))}}
	a := batchAnalyzer(t, cfg)
	in := analyzerIntent(t)
	in.Override = false
	in.Applications = []string{"ssl"}
	wait := batchRow(t, a, in)
	in.Applications = []string{"api"}
	other := batchRow(t, a, in)
	if !wait.NeedsReview || other.NeedsReview || !other.Firewalls[0].Plan.Ready() {
		t.Fatalf("fixture: %v, %v", wait.PendingScopes, other.PendingScopes)
	}
	issues, err := access.ReviewBatchContext(t.Context(), []*access.Assessment{wait, other})
	if err != nil || issues[1].Code != "" {
		t.Fatalf("unrelated application rejected: %v, %v", issues, err)
	}
}
