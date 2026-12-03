package design_test

import (
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/query"
)

// Temporary access ends at Until: through the rule's validity window where
// the vendor has one, else through a one-time schedule the plan creates.
// Either way the access holds now and is gone after Until.
func TestPlan_Until(t *testing.T) {
	t.Parallel()
	until := now.Add(48 * time.Hour)
	for _, tt := range []struct {
		name     string
		windows  bool
		schedule bool
	}{
		{"validity window", true, false},
		{"one-time schedule", false, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fw, err := firemon.Compile(lab())
			if err != nil {
				t.Fatal(err)
			}
			in := intent(t, "10.0.1.5", "172.16.0.10", "tcp/22")
			in.Until = until
			p, err := design.New(fw, design.Options{Now: func() time.Time { return now }, Capabilities: firemon.Capabilities{RuleWindows: tt.windows}}).Plan(in)
			if err != nil || !p.Verified {
				t.Fatalf("plan %v verified %v: %s %v", err, p.Verified, p.VerifyError, p.Unknown)
			}
			if err := p.VerifyBefore(fw, now); err != nil {
				t.Fatalf("fresh temporary plan: %v", err)
			}
			var schedule bool
			var window firemon.TimeWindow
			for _, c := range p.Changes {
				switch x := c.(type) {
				case design.AddSchedule:
					schedule = true
				case design.AddRule:
					window = x.Rule.Window
				}
			}
			if schedule != tt.schedule || (tt.windows && !window.End.Equal(until)) {
				t.Fatalf("changes %v", p.Changes)
			}
			cfg := fw.Config()
			if err := design.Apply(cfg, p.Changes); err != nil {
				t.Fatal(err)
			}
			after, err := firemon.Compile(cfg)
			if err != nil {
				t.Fatal(err)
			}
			observer := design.New(after, design.Options{Now: func() time.Time { return now }, Capabilities: firemon.Capabilities{RuleWindows: tt.windows}})
			if res, nat, err := observer.ObserveAccess(t.Context(), in); err != nil || nat != "" || res.Verdict != query.VerdictAllowed {
				t.Fatalf("reviewed time window: %v %q %v", res, nat, err)
			}
			// The current permit expires before this longer requested period.
			// A point-in-time query would incorrectly report access as satisfied.
			longer := in
			longer.Until = until.Add(time.Hour)
			if res, _, err := observer.ObserveAccess(t.Context(), longer); err == nil && res.Verdict == query.VerdictAllowed {
				t.Fatal("temporary permit closed a longer request")
			}
			e := query.New(after, query.Options{})
			if err := p.VerifyResult(after, until.Add(time.Hour)); err == nil {
				t.Fatal("expired access verified")
			}
			req := query.Request{Src: in.Src, Dst: in.Dst, Service: in.Service}
			for at, want := range map[time.Time]query.Verdict{now: query.VerdictAllowed, until.Add(time.Hour): query.VerdictDenied} {
				req.At = at
				if res, err := e.Query(req); err != nil || res.Verdict != want {
					t.Fatalf("at %s: %v %v, want %s", at, err, res.Verdict, want)
				}
			}
		})
	}
}

func TestPlanUntilScheduleCollisionAndDeviceClock(t *testing.T) {
	t.Parallel()
	loc, err := time.LoadLocation("Asia/Shanghai")
	if err != nil {
		t.Fatal(err)
	}
	in := intent(t, "10.0.1.5", "172.16.0.10", "tcp/22")
	in.Until = now.Add(time.Hour)
	cfg := lab()
	cfg.Location, cfg.TimeZone = loc, loc.String()
	p := plan(t, cfg, in)
	if !p.Ready() {
		t.Fatalf("device-local schedule: %s %v", p.VerifyError, p.Unknown)
	}
	var s firemon.Schedule
	for _, c := range p.Changes {
		if add, ok := c.(design.AddSchedule); ok {
			s = add.Schedule
		}
	}
	if len(s.Windows) != 1 || s.Windows[0].Start.Location() != loc || s.Windows[0].End.Location() != loc || !s.Windows[0].End.Equal(in.Until) {
		t.Fatalf("wrong device time: %+v", s)
	}
	s.Windows[0].End = in.Until.Add(time.Hour)
	cfg.Schedules = []firemon.Schedule{s}
	if got := plan(t, cfg, in); got.Verified || len(got.Changes) > 0 {
		t.Fatal("reused unrelated schedule beyond approved expiry")
	}
}
