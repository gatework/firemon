package hillstone

import (
	"strings"
	"testing"
)

// A month-day period renders back to text that parses to the same
// schedule: the rollback of deleting it restores it.
func TestRenderSchedule_MonthDaysRoundTrip(t *testing.T) {
	t.Parallel()
	text := "schedule \"m\"\n  periodic day-range 30 08:00:00 to 2 18:00:00\n  periodic day-in-month 11,18 09:00:00 to 12:00:00\nexit\n"
	cfg, err := New(Options{}).Parse(text)
	if err != nil || len(cfg.Schedules) != 1 {
		t.Fatal(err)
	}
	lines, err := renderSchedule(cfg.Schedules[0])
	if err != nil {
		t.Fatal(err)
	}
	again, err := New(Options{}).Parse(strings.Join(lines, "\n") + "\n")
	if err != nil || len(again.Schedules) != 1 || len(again.Diagnostics) != 0 {
		t.Fatalf("%v %+v", err, again.Diagnostics)
	}
	a, b := cfg.Schedules[0].Recurrences, again.Schedules[0].Recurrences
	if len(a) != len(b) || len(a) != 5 { // 30, 31, 1, 2 and 11,18
		t.Fatalf("%v\n%v", a, b)
	}
	for i := range a {
		if a[i].Start != b[i].Start || a[i].End != b[i].End || len(a[i].MonthDays) != len(b[i].MonthDays) || a[i].MonthDays[0] != b[i].MonthDays[0] {
			t.Fatalf("recurrence %d: %v vs %v", i, a[i], b[i])
		}
	}
}
