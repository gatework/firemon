package firemon

import (
	"fmt"
	"slices"
	"time"
)

const dayLength = 24 * time.Hour

// A policyCalendar represents daily boundaries on the westernmost local
// clock. With fixed offsets less than a day apart, every other clock reads
// either the same date or the next one. A single clock can also observe DST.
type policyCalendar struct {
	loc                                 *time.Location
	edges                               []time.Duration
	weekly, monthly, overnight, nextDay bool
	// Unreferenced days all give identical membership results.
	monthDay [32]int
}

func newPolicyCalendar(at time.Time, sources []timeSource) (policyCalendar, error) {
	var c policyCalendar
	var west int
	for _, src := range sources {
		if src.schedule == nil || len(src.schedule.Recurrences) == 0 {
			continue
		}
		_, offset := at.In(src.loc).Zone()
		if c.loc == nil || offset < west {
			west, c.loc = offset, src.loc
		}
	}
	for _, src := range sources {
		if src.schedule == nil || len(src.schedule.Recurrences) == 0 {
			continue
		}
		_, offset := at.In(src.loc).Zone()
		if offset-west >= int(dayLength/time.Second) || !stableDifference(at, c.loc, src.loc) {
			return policyCalendar{}, fmt.Errorf("%w: independent clock changes in %s and %s", ErrScheduleProof, c.loc, src.loc)
		}
		shift := time.Duration(offset-west) * time.Second
		c.nextDay = c.nextDay || shift != 0
		c.edge(0, shift)
		for _, r := range src.schedule.Recurrences {
			if err := c.track(src.schedule.Name, r); err != nil {
				return policyCalendar{}, err
			}
			c.edge(r.Start, shift)
			c.edge(r.End, shift)
		}
	}
	slices.Sort(c.edges)
	c.edges = slices.Compact(c.edges)
	return c, nil
}

func (c *policyCalendar) track(name string, r Recurrence) error {
	if r.Start < 0 || r.Start >= dayLength || r.End < 0 || r.End > dayLength {
		return fmt.Errorf("%w: invalid local time in %q", ErrScheduleProof, name)
	}
	c.weekly = c.weekly || len(r.Days) != 0
	if len(r.MonthDays) != 0 {
		c.monthly = true
		c.overnight = c.overnight || r.Start > r.End
		for _, d := range r.MonthDays {
			if d < 1 || d > 31 {
				return fmt.Errorf("%w: invalid month day in %q", ErrScheduleProof, name)
			}
			c.monthDay[d] = d
		}
	}
	return nil
}

func stableDifference(at time.Time, a, b *time.Location) bool {
	if a == b {
		return true
	}
	_, endA := at.In(a).ZoneBounds()
	_, endB := at.In(b).ZoneBounds()
	return endA.IsZero() && endB.IsZero()
}

func (c *policyCalendar) edge(offset, shift time.Duration) {
	c.edges = append(c.edges, (offset-shift+dayLength)%dayLength)
}

// The weekday fixes the weekday of adjacent dates too. A monthly
// recurrence can depend on yesterday (an overnight interval), today, and
// tomorrow (an eastern clock). Month and year cannot otherwise affect it.
type calendarDay struct {
	weekday                    time.Weekday
	yesterday, today, tomorrow int
}

func (c *policyCalendar) key(local time.Time) calendarDay {
	var key calendarDay
	if c.monthly {
		// Calendar arithmetic in UTC avoids guessing across a missing local midnight.
		date := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, time.UTC)
		key = c.monthKey(date.Add(-dayLength).Day(), date.Day(), date.Add(dayLength).Day())
	}
	if c.weekly {
		key.weekday = local.Weekday()
	}
	return key
}

func (c *policyCalendar) monthKey(previous, today, next int) calendarDay {
	key := calendarDay{today: c.monthDay[today]}
	if c.overnight {
		key.yesterday = c.monthDay[previous]
	}
	if c.nextDay {
		key.tomorrow = c.monthDay[next]
	}
	return key
}

func (c *policyCalendar) dayCount() int {
	n := 1
	if c.monthly {
		// Interior days have two consecutive neighbours. Month boundaries
		// contribute one last day and one first day for each possible length.
		days := make(map[calendarDay]bool)
		for day := 2; day <= 30; day++ {
			days[c.monthKey(day-1, day, day+1)] = true
		}
		for last := 28; last <= 31; last++ {
			days[c.monthKey(last-1, last, 1)] = true
			days[c.monthKey(last, 1, 2)] = true
		}
		n = len(days)
	}
	if c.weekly {
		n *= 7
	}
	return n
}

// collect visits each distinct full day once per absolute interval.
// Transitions split a day into constant-offset pieces. Both occurrences
// of a repeated hour are sampled, and skipped local times are never made
// into instants. A partial day cannot prove coverage of a later full day.
func (c *policyCalendar) collect(in *instants, start, until time.Time, needed int) error {
	seen := make(map[calendarDay]bool)
	for t := start; len(seen) < needed && (until.IsZero() || t.Before(until)); {
		in.days++
		if in.days > maxPolicyInstants {
			return fmt.Errorf("%w: calendar coverage exceeds %d days", ErrScheduleProof, maxPolicyInstants)
		}
		local := t.In(c.loc)
		elapsed := timeOfDay(local)
		midnight := local.Add(-elapsed)
		next := midnight.Add(dayLength)
		_, change := local.ZoneBounds()
		for _, edge := range []time.Time{change, until} {
			if !edge.IsZero() && edge.Before(next) {
				next = edge
			}
		}
		if !next.After(t) {
			return fmt.Errorf("%w: unresolved clock transition in %s", ErrScheduleProof, c.loc)
		}
		key := c.key(local)
		if !seen[key] {
			if err := c.addEdges(in, midnight, t, next); err != nil {
				return err
			}
			if elapsed == 0 && next.Sub(t) == dayLength {
				seen[key] = true
			}
		}
		t = next
	}
	return nil
}

func (c *policyCalendar) addEdges(in *instants, midnight, start, end time.Time) error {
	if err := in.add(start); err != nil {
		return err
	}
	for _, offset := range c.edges {
		t := midnight.Add(offset)
		if t.After(start) && t.Before(end) {
			if err := in.add(t); err != nil {
				return err
			}
		}
	}
	return nil
}
