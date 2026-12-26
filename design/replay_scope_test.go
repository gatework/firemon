package design_test

import (
	"errors"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
)

func TestNamedScheduleRequiredEvenForExistingPermit(t *testing.T) {
	t.Parallel()
	cfg := lab(rule("1", firemon.ActionPermit, "trust", "dmz", nil, nil, "HTTPS"))
	end := now.Add(time.Hour)
	cfg.Schedules = []firemon.Schedule{
		{Name: "window", Windows: []firemon.TimeWindow{{Start: now, End: end}}},
		{Name: "old", Windows: []firemon.TimeWindow{{Start: now.Add(-time.Hour), End: now}}},
		{Name: "unread", Unsupported: "unknown recurrence"},
	}
	in := intent(t, "10.0.1.5", "172.16.0.10", "tcp/443")
	for _, name := range []string{"old", "missing", "unread"} {
		in.Schedule = name
		if p := plan(t, cfg, in); p.Verified || p.Status != design.StatusIndeterminate {
			t.Errorf("%s: accepted invalid approval window, %s", name, p.Status)
		}
	}
	in.Schedule = "window"
	p := plan(t, cfg, in)
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Verified || p.VerifyBefore(fw, end.Add(-time.Second)) != nil {
		t.Fatal("valid window was rejected")
	}
	if err := p.VerifyBefore(fw, end); !errors.Is(err, design.ErrPlanChanged) {
		t.Errorf("expired schedule accepted on replay: %v", err)
	}
	_, _, err = design.New(fw, design.Options{Now: func() time.Time { return end }}).ObserveAccess(t.Context(), in)
	if !errors.Is(err, firemon.ErrScheduleProof) {
		t.Errorf("expired schedule counted as satisfied: %v", err)
	}
}

func TestReplayRejectsMissingDenyApproval(t *testing.T) {
	t.Parallel()
	cfg := lab(rule("1", firemon.ActionDeny, "trust", "dmz", []firemon.AddressRef{firemon.NamedAddress("ops")}, nil, "HTTPS"))
	in := intent(t, "10.0.1.5", "172.16.0.10", "tcp/443")
	in.Override = true
	p := plan(t, cfg, in)
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Ready() || len(p.Bypassed) != 1 || p.VerifyBefore(fw, now) != nil {
		t.Fatalf("invalid control plan: %+v", p)
	}
	p.Bypassed = nil
	if err := p.VerifyBefore(fw, now); !errors.Is(err, design.ErrPlanChanged) {
		t.Fatalf("missing deny approval passed verification: %v", err)
	}
}

func TestReplayRejectsAlteredCleanupRollback(t *testing.T) {
	t.Parallel()
	cfg := lab(rule("1", firemon.ActionPermit, "trust", "dmz", nil, nil, "HTTPS"), rule("2", firemon.ActionDeny, "trust", "dmz", nil, nil))
	cfg.Rules[0].Disabled = true
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	remove := design.DeleteRule{Rule: cfg.Rules[0], Next: "2"}
	p, err := design.NewCleanupPlan(fw, []design.Change{remove}, now, func(*firemon.Firewall, *firemon.Firewall, time.Time) error { return nil })
	if err != nil || !p.Ready() || p.VerifyBefore(fw, now) != nil {
		t.Fatalf("control: %v, %+v", err, p)
	}
	after, err := p.ApplyVerifiedContext(t.Context(), fw, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.VerifyResult(after, now); err != nil {
		t.Fatal(err)
	}
	remove.Next = ""
	if err := design.Apply(fw.Config(), []design.Change{remove}); !errors.Is(err, design.ErrPlanChanged) {
		t.Errorf("accepted changed rollback position: %v", err)
	}
	remove.Next = "2"
	remove.Rule.Disabled = false
	remove.Rule.Services = nil
	if err := design.Apply(fw.Config(), []design.Change{remove}); !errors.Is(err, design.ErrPlanChanged) {
		t.Errorf("accepted changed rollback definition: %v", err)
	}
	p.Changes[0] = remove
	if err := p.VerifyBefore(fw, now); err == nil {
		t.Fatal("rollback would restore an enabled wildcard permit")
	}
	if err := p.VerifyResult(after, now); !errors.Is(err, design.ErrPlanChanged) {
		t.Fatalf("readback accepted altered rollback: %v", err)
	}
}

func TestReadbackRejectsUnverifiedConflict(t *testing.T) {
	t.Parallel()
	cfg := lab(rule("1", firemon.ActionDeny, "trust", "dmz", []firemon.AddressRef{firemon.NamedAddress("ops")}, nil, "HTTPS"))
	p := plan(t, cfg, intent(t, "10.0.1.5", "172.16.0.10", "tcp/443"))
	if p.Verified || p.Status != design.StatusConflict || len(p.Changes) != 0 {
		t.Fatal("expected unresolved conflict")
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.VerifyResult(fw, now); !errors.Is(err, design.ErrPlanChanged) {
		t.Fatalf("readback accepted unverified conflict: %v", err)
	}
}

func TestRuleEditsRequireExactRollback(t *testing.T) {
	t.Parallel()
	refs := []firemon.AddressRef{firemon.NamedAddress("ops"), firemon.NamedAddress("web")}
	cfg := lab(rule("1", firemon.ActionPermit, "trust", "dmz", refs, refs, "HTTPS", "SSH"))
	for field, existing := range map[design.Field]string{
		design.FieldSource: "ops", design.FieldDestination: "web", design.FieldService: "HTTPS",
	} {
		for _, change := range []design.Change{
			design.ReduceRule{RuleID: "1", Field: field, Names: []string{existing, "extra"}},
			design.ReduceRule{RuleID: "1", Field: field, Names: []string{existing, existing}},
			design.ExtendRule{RuleID: "1", Field: field, Names: []string{existing, "extra"}},
			design.ExtendRule{RuleID: "1", Field: field, Names: []string{"extra", "extra"}},
		} {
			if err := design.Apply(cfg.Clone(), []design.Change{change}); !errors.Is(err, design.ErrPlanChanged) {
				t.Errorf("accepted non-invertible %v: %v", change, err)
			}
		}
	}
}

func TestReplayRejectsTransientPermit(t *testing.T) {
	t.Parallel()
	cfg := lab()
	p := plan(t, cfg, intent(t, "10.0.2.5", "172.16.0.10", "tcp/443"))
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	temporary := firemon.SecurityRuleSpec{ID: "999", Action: firemon.ActionPermit}
	p.Changes = append(p.Changes, design.AddRule{Rule: temporary}, design.DeleteRule{Rule: temporary})
	if after, err := p.ApplyTo(fw); err != nil || after.Fingerprint() != p.ExpectedFingerprint() {
		t.Fatalf("control: transient permit changed final result: %v", err)
	}
	if _, err := p.ApplyVerifiedContext(t.Context(), fw, now); !errors.Is(err, design.ErrPlanChanged) {
		t.Fatalf("accepted unreviewed transient permit: %v", err)
	}
}

func TestReplayRejectsClearedConflicts(t *testing.T) {
	t.Parallel()
	cfg := lab(rule("3", firemon.ActionDeny, "", "", []firemon.AddressRef{inline("10.0.2.5/32")}, nil))
	p := plan(t, cfg, intent(t, "10.0.2.4-10.0.2.5", "172.16.0.10", "tcp/443"))
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Verified || p.Status != design.StatusConflict || len(p.Changes) == 0 {
		t.Fatal("expected a partial proof with an unresolved conflict")
	}
	p.Conflicts, p.Status = nil, design.StatusChange
	if _, err := p.ApplyVerifiedContext(t.Context(), fw, now); !errors.Is(err, design.ErrPlanChanged) {
		t.Fatalf("changed status elevated a partial proof to complete: %v", err)
	}
}
