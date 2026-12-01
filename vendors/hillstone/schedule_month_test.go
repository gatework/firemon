package hillstone_test

import (
	"testing"
	"time"

	"github.com/gatework/firemon/vendors/hillstone"
)

// Month-day periods: day-in-month repeats on the listed days, day-range
// runs continuously from one day of the month to another, its end
// inclusive to the second.
func TestParse_MonthSchedules(t *testing.T) {
	t.Parallel()
	cfg, err := hillstone.New(hillstone.Options{}).Parse("schedule \"m\"\n" +
		"  periodic day-range 1 08:00:00 to 3 18:00:00\n" +
		"  periodic day-in-month 11,18 09:00:00 to 12:00:00\n" +
		"exit\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Schedules) != 1 || cfg.Schedules[0].Unsupported != "" || len(cfg.Diagnostics) != 0 {
		t.Fatalf("%+v %+v", cfg.Schedules, cfg.Diagnostics)
	}
	s := cfg.Schedules[0]
	at := func(day, h, m, sec int) bool { return s.ActiveAt(time.Date(2026, 11, day, h, m, sec, 0, time.UTC)) }
	for _, c := range []struct {
		day, h, m, s int
		want         bool
	}{
		{1, 7, 59, 59, false}, {1, 8, 0, 0, true}, {2, 3, 0, 0, true}, {3, 18, 0, 0, true}, {3, 18, 0, 1, false},
		{11, 10, 0, 0, true}, {11, 12, 0, 1, false}, {12, 10, 0, 0, false}, {18, 9, 0, 0, true},
	} {
		if got := at(c.day, c.h, c.m, c.s); got != c.want {
			t.Errorf("day %d %02d:%02d:%02d active %v, want %v", c.day, c.h, c.m, c.s, got, c.want)
		}
	}
}
