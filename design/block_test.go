package design_test

import (
	"slices"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func blockPlan(t *testing.T, cfg *firemon.Config, in design.Intent) *design.BlockPlan {
	t.Helper()
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p, err := design.New(fw, design.Options{Now: func() time.Time { return now }, Capabilities: firemon.Capabilities{LogDeny: true}}).PlanBlock(in)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// A block denies the traffic on every zone pair with one rule before the
// first rule that may match it; traffic a deny rule already decides
// everywhere needs nothing; traffic only the default denies gets a rule.
func TestPlanBlock(t *testing.T) {
	t.Parallel()
	in := intent(t, "any", "172.16.0.10", "tcp/445")
	in.Name = ""
	permitAll := rule("1", firemon.ActionPermit, "", "", nil, nil)
	p := blockPlan(t, lab(permitAll), in)
	add, ok := p.Changes[len(p.Changes)-1].(design.AddRule)
	if !ok || !p.Verified || add.Before != "1" || add.Rule.Action != firemon.ActionDeny || add.Rule.Name != "B-20261117-001" ||
		len(add.Rule.From) != 0 || len(add.Rule.To) != 0 || !add.Rule.Log.Deny {
		t.Fatalf("block before the permit: verified %v %q %+v", p.Verified, p.VerifyError, p.Changes)
	}
	denyAll := rule("2", firemon.ActionDeny, "", "", nil, []firemon.AddressRef{inline("172.16.0.0/24")})
	p = blockPlan(t, lab(denyAll, permitAll), in)
	if p.Status != design.StatusNoChange || !slices.Equal(p.BlockedBy, []string{"2"}) {
		t.Fatalf("already blocked by rule 2: %s %v %v", p.Status, p.BlockedBy, p.Changes)
	}
	p = blockPlan(t, lab(), in)
	if p.Status != design.StatusChange || !p.Verified {
		t.Fatalf("only the default denies it: %s %v", p.Status, p.Changes)
	}
}

// Blocking one application on a shared port must preserve the permit for the other.
func TestPlanBlockApplicationScope(t *testing.T) {
	t.Parallel()
	cfg := lab(rule("1", firemon.ActionPermit, "", "", nil, nil))
	cfg.Applications = firemon.ServiceBook{"ssh": {firemon.PortEntry(6, traffic.Port(22))}, "other": {firemon.PortEntry(6, traffic.Port(22))}}
	in := intent(t, "10.0.1.5", "172.16.0.10", "any")
	in.Applications = []string{"ssh"}
	b := blockPlan(t, cfg, in)
	if !b.Ready() {
		t.Fatalf("block: %s %v", b.VerifyError, b.Unknown)
	}
	if err := design.Apply(cfg, b.Changes); err != nil {
		t.Fatal(err)
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		app  string
		want query.Verdict
	}{{"ssh", query.VerdictDenied}, {"other", query.VerdictAllowed}} {
		req := in.Request(now)
		req.Applications = []string{tc.app}
		res, err := query.New(fw, query.Options{}).Query(req)
		if err != nil || res.Verdict != tc.want {
			t.Fatalf("%s: %v %v", tc.app, res, err)
		}
	}
}

func TestPortlessApplicationChanges(t *testing.T) {
	t.Parallel()
	for _, block := range []bool{false, true} {
		cfg := lab()
		cfg.Semantics.PortServicesOnly = true
		ping, _ := traffic.ParseServiceSet("icmp/8")
		cfg.Applications = firemon.ServiceBook{"ping": firemon.ServiceEntries(ping), "other": firemon.ServiceEntries(ping)}
		before, after := query.VerdictDenied, query.VerdictAllowed
		if block {
			cfg.Rules = []firemon.SecurityRuleSpec{rule("1", firemon.ActionPermit, "", "", nil, nil)}
			before, after = after, before
		}
		in := intent(t, "10.0.1.5", "172.16.0.10", "any")
		in.Applications = []string{"ping"}
		var p *design.Plan
		if block {
			p = blockPlan(t, cfg, in).Plan
		} else {
			p = plan(t, cfg, in)
		}
		if !p.Ready() {
			t.Errorf("block=%v: %s, %v", block, p.VerifyError, p.Unknown)
			continue
		}
		if err := design.Apply(cfg, p.Changes); err != nil {
			t.Fatal(err)
		}
		fw, err := firemon.Compile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			app, service string
			want         query.Verdict
		}{{"ping", "icmp/8", after}, {"ping", "icmp/0", before}, {"other", "icmp/8", before}} {
			probe := intent(t, "10.0.1.5", "172.16.0.10", tc.service).Request(now)
			probe.Applications = []string{tc.app}
			res, err := query.New(fw, query.Options{}).Query(probe)
			if err != nil || res.Verdict != tc.want {
				t.Fatalf("block=%v %s %s: %v %v", block, tc.app, tc.service, res, err)
			}
		}
	}
	cfg := lab()
	cfg.Semantics.PortServicesOnly = true
	in := intent(t, "10.0.1.5", "172.16.0.10", "icmp")
	if b := blockPlan(t, cfg, in); b.Ready() || len(b.Unknown) == 0 {
		t.Fatal("a block needing an unrepresentable service object was ready to deploy")
	}
}

func TestMergeRechecksEarlierAccess(t *testing.T) {
	t.Parallel()
	fw, err := firemon.Compile(lab())
	if err != nil {
		t.Fatal(err)
	}
	in := intent(t, "10.0.1.5", "172.16.0.10", "tcp/22")
	opts := design.Options{Now: func() time.Time { return now }}
	permit, err := design.New(fw, opts).Plan(in)
	if err != nil || !permit.Ready() {
		t.Fatalf("permit: %v %v", permit, err)
	}
	cfg := fw.Config()
	if err := design.Apply(cfg, permit.Changes); err != nil {
		t.Fatal(err)
	}
	opened, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	block, err := design.New(opened, opts).PlanBlock(in)
	if err != nil || !block.Ready() {
		t.Fatalf("block: %v %v", block, err)
	}
	both := design.Merge(permit, block.Plan)
	if err := design.VerifyParts(fw, both, []design.Intent{in, in}, now); err == nil || both.Verified {
		t.Fatal("combined plan lost its earlier access proof")
	}
}
