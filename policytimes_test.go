package firemon_test

import (
	"errors"
	"testing"
	"time"

	"github.com/gatework/firemon"
)

func timedFirewall(t *testing.T) *firemon.Firewall {
	t.Helper()
	cfg := sampleConfig()
	weekdays := []time.Weekday{time.Monday, time.Tuesday, time.Wednesday, time.Thursday, time.Friday}
	cfg.Schedules = append(cfg.Schedules,
		firemon.Schedule{Name: "work", Recurrences: []firemon.Recurrence{{Days: weekdays, Start: 9 * time.Hour, End: 18 * time.Hour}}},
		firemon.Schedule{Name: "night", Recurrences: []firemon.Recurrence{{Start: 22 * time.Hour, End: 6 * time.Hour}}},
		firemon.Schedule{Name: "odd", Unsupported: "monthly on the last weekday"},
	)
	cfg.Rules = append(cfg.Rules,
		firemon.SecurityRuleSpec{ID: "work", Schedule: "work", Action: firemon.ActionPermit},
		firemon.SecurityRuleSpec{ID: "night", Schedule: "night", Action: firemon.ActionDeny},
		firemon.SecurityRuleSpec{ID: "future", Action: firemon.ActionPermit,
			Window: firemon.TimeWindow{Start: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}},
		firemon.SecurityRuleSpec{ID: "odd", Schedule: "odd", Action: firemon.ActionPermit},
	)
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return fw
}

func rules(t *testing.T, fw *firemon.Firewall, ids ...string) []*firemon.SecurityRule {
	t.Helper()
	out := make([]*firemon.SecurityRule, len(ids))
	for i, id := range ids {
		r, ok := fw.Rule(id)
		if !ok {
			t.Fatalf("rule %s", id)
		}
		out[i] = r
	}
	return out
}

// states lists, for each instant, which rules are active.
func states(times []time.Time, rs []*firemon.SecurityRule) map[string]bool {
	out := map[string]bool{}
	for _, at := range times {
		key := ""
		for _, r := range rs {
			if r.ActiveAt(at) {
				key += "1"
			} else {
				key += "0"
			}
		}
		out[key] = true
	}
	return out
}

func TestFirewall_PolicyTimes(t *testing.T) {
	t.Parallel()
	fw := timedFirewall(t)
	at := time.Date(2026, 11, 20, 12, 0, 0, 0, time.UTC) // a Friday, inside working hours
	tests := []struct {
		name     string
		schedule string
		timed    []string
		want     []string // every activity combination, in rule order
	}{
		{"permanent policy needs one instant", "", nil, []string{""}},
		{"one schedule on and off", "", []string{"work"}, []string{"1", "0"}},
		{"disjoint schedules", "", []string{"work", "night"}, []string{"10", "00", "01"}},
		{"only during the requested schedule", "work", []string{"night"}, []string{"0"}},
		{"far validity window", "", []string{"future"}, []string{"0", "1"}},
		{"unmodelled schedule does not split time", "", []string{"odd"}, []string{"0"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rs := rules(t, fw, tt.timed...)
			times, err := fw.PolicyTimes(at, tt.schedule, rs)
			if err != nil {
				t.Fatal(err)
			}
			if !times[0].Equal(at) && tt.schedule == "" {
				t.Errorf("first instant %s, want %s", times[0], at)
			}
			got := states(times, rs)
			if len(got) != len(tt.want) || len(times) != len(tt.want) {
				t.Fatalf("instants %v cover %v, want exactly %v", times, got, tt.want)
			}
			for _, w := range tt.want {
				if !got[w] {
					t.Errorf("combination %q missing from %v", w, got)
				}
			}
		})
	}
}

func TestFirewall_PolicyTimes_errors(t *testing.T) {
	t.Parallel()
	fw := timedFirewall(t)
	after := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	for name, schedule := range map[string]string{"unknown": "nope", "unmodelled": "odd", "expired": "q4"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := fw.PolicyTimes(after, schedule, nil); !errors.Is(err, firemon.ErrScheduleProof) {
				t.Errorf("err = %v", err)
			}
		})
	}
}

func TestRecurrence_Contains_monthDays(t *testing.T) {
	t.Parallel()
	first := firemon.Recurrence{MonthDays: []int{1}, Start: 22 * time.Hour, End: 2 * time.Hour}
	tests := []struct {
		at   time.Time
		want bool
	}{
		{time.Date(2026, 12, 1, 23, 0, 0, 0, time.UTC), true},  // evening of the 1st
		{time.Date(2026, 12, 2, 1, 0, 0, 0, time.UTC), true},   // past midnight, started on the 1st
		{time.Date(2026, 12, 2, 23, 0, 0, 0, time.UTC), false}, // the 2nd
		{time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC), false},  // morning of the 1st: started on the 30th
	}
	for _, tt := range tests {
		if got := first.Contains(tt.at); got != tt.want {
			t.Errorf("%s: got %v", tt.at, got)
		}
	}
}

func TestPolicyTimesRequestedAbsoluteWindow(t *testing.T) {
	t.Parallel()
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	start := at.Add(32 * time.Hour)
	cfg := sampleConfig()
	cfg.Schedules = []firemon.Schedule{{Name: "future", Windows: []firemon.TimeWindow{{Start: start, End: start.Add(time.Hour)}}}}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	times, err := fw.PolicyTimes(at, "future", nil)
	if err != nil || len(times) != 1 || !times[0].Equal(start) {
		t.Fatalf("first instant %v, want %v, err %v", times, start, err)
	}
}

func TestPolicyTimesMonthlyProof(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("east", 8*3600)
	at := time.Date(2027, 2, 2, 0, 0, 0, 0, loc)
	monthly := firemon.Recurrence{MonthDays: []int{31}, Start: 22 * time.Hour, End: 2 * time.Hour}
	weekly := firemon.Recurrence{Days: []time.Weekday{time.Thursday}, Start: 0, End: time.Hour}
	cfg := sampleConfig()
	cfg.Location = loc
	cfg.Schedules = []firemon.Schedule{
		{Name: "month", Recurrences: []firemon.Recurrence{monthly}},
		{Name: "week", Recurrences: []firemon.Recurrence{weekly}},
	}
	cfg.Rules = []firemon.SecurityRuleSpec{
		{ID: "block", Schedule: "month", Action: firemon.ActionDeny},
		{ID: "pass", Schedule: "week", Action: firemon.ActionPermit},
	}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	rs := rules(t, fw, "block", "pass")
	times, err := fw.PolicyTimes(at, "", rs)
	if err != nil {
		t.Fatal(err)
	}
	if got := states(times, rs); len(got) != 4 {
		t.Fatalf("monthly deny missing from weekly proof: %v at %v", got, times)
	}
	times, err = fw.PolicyTimes(at, "month", rs[1:])
	first := time.Date(2027, 3, 31, 22, 0, 0, 0, loc)
	if err != nil || len(times) != 2 || !times[0].Equal(first) || !times[1].Equal(first.Add(2*time.Hour)) {
		t.Fatalf("monthly/weekly overlap: %v, %v", times, err)
	}
}

func TestPolicyTimesDSTTransitionInsideWindow(t *testing.T) {
	t.Parallel()
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	// 01:30 local occurs twice. At 05:45 UTC the first occurrence is over.
	at := time.Date(2027, 11, 7, 5, 45, 0, 0, time.UTC)
	cfg := sampleConfig()
	cfg.Location = loc
	cfg.Schedules = []firemon.Schedule{{Name: "repeated", Recurrences: []firemon.Recurrence{{Start: time.Hour + 30*time.Minute, End: time.Hour + 40*time.Minute}}}}
	cfg.Rules = []firemon.SecurityRuleSpec{{ID: "block", Action: firemon.ActionDeny, Schedule: "repeated", Window: firemon.TimeWindow{End: at.Add(time.Hour)}}}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	times, err := fw.PolicyTimes(at, "", fw.Rules())
	if err != nil || len(times) != 2 || !times[1].Equal(at.Add(45*time.Minute)) {
		t.Fatalf("second occurrence of 01:30 omitted: %v, %v", times, err)
	}
}

func TestPolicyTimesUnmodelledScheduleRetainsValidityWindow(t *testing.T) {
	t.Parallel()
	at := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	start := at.Add(time.Hour)
	cfg := sampleConfig()
	cfg.Schedules = []firemon.Schedule{{Name: "unknown", Unsupported: "unrecognized time restriction"}}
	cfg.Rules = []firemon.SecurityRuleSpec{{
		ID: "possible", Action: firemon.ActionPermit, Schedule: "unknown",
		Window: firemon.TimeWindow{Start: start, End: start.Add(time.Hour)},
	}}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	times, err := fw.PolicyTimes(at, "", fw.Rules())
	if err != nil || len(times) != 2 || !times[0].Equal(at) || !times[1].Equal(start) {
		t.Fatalf("an unknown rule could match inside its window: %v, %v", times, err)
	}
}

func TestPolicyTimesMonthlyWeekdayInDSTZone(t *testing.T) {
	t.Parallel()
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2027, 2, 1, 0, 0, 0, 0, loc)
	cfg := sampleConfig()
	cfg.Location = loc
	cfg.Schedules = []firemon.Schedule{{Name: "month", Recurrences: []firemon.Recurrence{{
		MonthDays: []int{31}, Days: []time.Weekday{time.Wednesday}, Start: 9 * time.Hour, End: 10 * time.Hour,
	}}}}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	times, err := fw.PolicyTimes(at, "month", nil)
	if err != nil || len(times) != 1 || !times[0].Equal(time.Date(2027, 3, 31, 9, 0, 0, 0, loc)) {
		t.Fatalf("first matching Wednesday: %v, %v", times, err)
	}
}

func TestRecurrenceSubsecondEdges(t *testing.T) {
	t.Parallel()
	at := time.Date(2027, 3, 31, 9, 0, 0, 0, time.UTC)
	r := firemon.Recurrence{Start: 9*time.Hour + time.Millisecond, End: 9*time.Hour + 2*time.Millisecond}
	if r.Contains(at) || !r.Contains(at.Add(time.Millisecond)) || r.Contains(at.Add(2*time.Millisecond)) {
		t.Fatal("recurrence must include the exact start and exclude the exact end")
	}
}

func TestPolicyTimesDifferentLocalDates(t *testing.T) {
	t.Parallel()
	at := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	compile := func(loc *time.Location, day int, hour time.Duration) *firemon.Firewall {
		t.Helper()
		cfg := sampleConfig()
		cfg.Location = loc
		cfg.Schedules = []firemon.Schedule{{Name: "local", Recurrences: []firemon.Recurrence{{MonthDays: []int{day}, Start: hour, End: hour + time.Hour}}}}
		cfg.Rules = []firemon.SecurityRuleSpec{{ID: "route", Action: firemon.ActionPermit, Schedule: "local"}}
		fw, err := firemon.Compile(cfg)
		if err != nil {
			t.Fatal(err)
		}
		return fw
	}
	west := compile(time.UTC, 28, 20*time.Hour)
	east := compile(time.FixedZone("east", 8*3600), 1, 4*time.Hour)
	times, err := west.PolicyTimes(at, "local", east.Rules())
	if err != nil || len(times) != 2 || !east.Rules()[0].ActiveAt(times[0]) || east.Rules()[0].ActiveAt(times[1]) {
		t.Fatalf("February and March differ at 20:00 UTC on the 28th: %v, %v", times, err)
	}
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	dst := compile(loc, 28, 16*time.Hour)
	if _, err := west.PolicyTimes(at, "local", dst.Rules()); !errors.Is(err, firemon.ErrScheduleProof) {
		t.Fatalf("independent clock changes require a separate proof: %v", err)
	}
}
