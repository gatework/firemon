package design_test

import (
	"errors"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
)

func TestPlanMonthlyDenyInsideFutureWindow(t *testing.T) {
	t.Parallel()
	deny := rule("1", firemon.ActionDeny, "trust", "dmz", nil, nil, "HTTPS")
	deny.Schedule = "month-end"
	cfg := lab(deny)
	start := time.Date(2027, 1, 31, 22, 0, 0, 0, time.UTC)
	end := start.Add(4 * time.Hour)
	cfg.Schedules = []firemon.Schedule{
		{Name: "month-end", Recurrences: []firemon.Recurrence{{MonthDays: []int{31}, Start: 23 * time.Hour, End: 2 * time.Hour}}},
		{Name: "migration", Windows: []firemon.TimeWindow{{Start: start, End: end}}},
	}
	in := intent(t, "10.0.1.9", "172.16.0.10", "tcp/443")
	in.Schedule = "migration"
	if p := plan(t, cfg, in); p.Status != design.StatusConflict || len(p.Changes) > 0 {
		t.Fatalf("deny applies during part of migration: %v, %v", p.Status, p.Changes)
	}
	cfg.Schedules[1].Windows[0].End = start.Add(time.Hour)
	p := plan(t, cfg, in)
	if !p.Ready() || !p.Verified {
		t.Fatalf("migration ends exactly when deny starts: %v, %v, %s", p.Status, p.Unknown, p.VerifyError)
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.VerifyBefore(fw, start); err != nil {
		t.Fatal(err)
	}
	if err := p.VerifyBefore(fw, start.Add(time.Hour)); !errors.Is(err, design.ErrPlanChanged) {
		t.Fatalf("expired migration accepted at replay: %v", err)
	}
}
