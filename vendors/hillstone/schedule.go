package hillstone

import (
	"strconv"
	"strings"
	"time"

	"github.com/gatework/firemon"
)

// schedule parses: schedule "NAME"
//
//	absolute [start M/D/YYYY HH:MM:SS] end M/D/YYYY HH:MM:SS
//	periodic daily|weekdays|weekend|DAY... HH:MM:SS to HH:MM:SS
//	description "TEXT"
//
// A period spanning days ("monday 08:00 to friday 18:00") becomes one
// recurrence per day; "day-range D1 HH:MM:SS to D2 HH:MM:SS" likewise
// becomes one recurrence per day of the month, and "day-in-month D,D…"
// one recurrence on those days. A schedule with an unparsed period makes
// the rules using it undecidable.
func (s *state) schedule(b block, head *words) {
	name := head.next()
	sch := s.schedules.upsert(name, func() firemon.Schedule { return firemon.Schedule{Name: name} })
	for _, l := range b.body {
		w := newWords(l.Text)
		switch w.next() {
		case "absolute":
			win, ok := s.absolute(w)
			if !ok {
				s.diagnose(l, "invalid absolute schedule")
				sch.Unsupported = "absolute: " + strings.TrimSpace(l.Text)
				continue
			}
			sch.Windows = append(sch.Windows, win)
		case "periodic":
			rs, ok := periodic(w)
			if !ok {
				s.diagnose(l, "unsupported periodic schedule")
				sch.Unsupported = strings.TrimSpace(l.Text)
				continue
			}
			sch.Recurrences = append(sch.Recurrences, rs...)
		case "description":
			sch.Description = w.next()
		case "":
			continue
		default:
			s.diagnose(l, "unsupported schedule attribute")
			sch.Unsupported = strings.TrimSpace(l.Text)
			continue
		}
		s.mark(l)
	}
}

func (s *state) absolute(w *words) (firemon.TimeWindow, bool) {
	var win firemon.TimeWindow
	for !w.done() {
		var target *time.Time
		switch w.next() {
		case "start":
			target = &win.Start
		case "end":
			target = &win.End
		default:
			return firemon.TimeWindow{}, false
		}
		t, ok := s.dateTime(w)
		if !ok {
			return firemon.TimeWindow{}, false
		}
		*target = t
	}
	return win, !win.End.IsZero() && win.Start.Before(win.End)
}

// dateTime parses "M/D/YYYY [HH:MM[:SS]]" in the device time zone.
func (s *state) dateTime(w *words) (time.Time, bool) {
	date := w.next()
	clock := "00:00:00"
	if strings.Contains(w.peek(), ":") {
		clock = w.next()
		if strings.Count(clock, ":") == 1 {
			clock += ":00"
		}
	}
	t, err := time.ParseInLocation("1/2/2006 15:4:5", date+" "+clock, s.loc)
	return t, err == nil
}

func periodic(w *words) ([]firemon.Recurrence, bool) {
	switch w.peek() {
	case "day-in-month":
		w.next()
		days, ok := monthDays(w.next())
		if !ok {
			return nil, false
		}
		var r firemon.Recurrence
		if r.Start, r.End, ok = clockSpan(w); !ok {
			return nil, false
		}
		r.MonthDays = days
		return []firemon.Recurrence{r}, true
	case "day-range":
		w.next()
		return monthSpan(w)
	}
	if from, ok := weekday(w.peek()); ok && w.peekAt(2) == "to" {
		if to, ok := weekday(w.peekAt(3)); ok {
			return spanning(w, from, to)
		}
	}
	r, ok := sameDay(w)
	if !ok {
		return nil, false
	}
	return []firemon.Recurrence{r}, true
}

// spanning reads "DAY HH:MM:SS to DAY HH:MM:SS": a continuous period from
// one weekday to another, as one recurrence per day.
func spanning(w *words, from, to time.Weekday) ([]firemon.Recurrence, bool) {
	w.next()
	start, ok1 := clockOffset(w.next())
	w.next() // to
	w.next()
	end, ok2 := clockOffset(w.next())
	if !ok1 || !ok2 || !w.done() {
		return nil, false
	}
	end = min(end+time.Second, 24*time.Hour) // inclusive to the second
	if from == to {
		return nil, false // a week-long period: not a form StoneOS writes
	}
	out := []firemon.Recurrence{{Days: []time.Weekday{from}, Start: start, End: 24 * time.Hour}}
	for d := (from + 1) % 7; d != to; d = (d + 1) % 7 {
		out = append(out, firemon.Recurrence{Days: []time.Weekday{d}, Start: 0, End: 24 * time.Hour})
	}
	return append(out, firemon.Recurrence{Days: []time.Weekday{to}, Start: 0, End: end}), true
}

func sameDay(w *words) (firemon.Recurrence, bool) {
	var r firemon.Recurrence
	switch kw := w.peek(); kw {
	case "daily":
		w.next()
	case "weekdays":
		w.next()
		r.Days = []time.Weekday{time.Monday, time.Tuesday, time.Wednesday, time.Thursday, time.Friday}
	case "weekend":
		w.next()
		r.Days = []time.Weekday{time.Saturday, time.Sunday}
	default:
		for {
			d, ok := weekday(w.peek())
			if !ok {
				break
			}
			w.next()
			r.Days = append(r.Days, d)
		}
		if len(r.Days) == 0 {
			return firemon.Recurrence{}, false
		}
	}
	var ok bool
	if r.Start, r.End, ok = clockSpan(w); !ok {
		return firemon.Recurrence{}, false
	}
	return r, true
}

// clockSpan reads "HH:MM:SS to HH:MM:SS" to the end of the line. StoneOS
// end times are inclusive to the second.
func clockSpan(w *words) (start, end time.Duration, ok bool) {
	start, ok = clockOffset(w.next())
	if !ok || w.next() != "to" {
		return 0, 0, false
	}
	last, ok := clockOffset(w.next())
	if !ok || !w.done() {
		return 0, 0, false
	}
	return start, min(last+time.Second, 24*time.Hour), true
}

func weekday(text string) (time.Weekday, bool) {
	for d := time.Sunday; d <= time.Saturday; d++ {
		if strings.EqualFold(text, d.String()) {
			return d, true
		}
	}
	return 0, false
}

func clockOffset(text string) (time.Duration, bool) {
	if strings.Count(text, ":") == 1 {
		text += ":00"
	}
	if text == "24:00:00" || text == "24:0:0" {
		return 24 * time.Hour, true
	}
	t, err := time.Parse("15:4:5", text)
	if err != nil {
		return 0, false
	}
	return time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute + time.Duration(t.Second())*time.Second, true
}

// monthDays parses "3,11,12": days of the month, 1-31.
func monthDays(text string) ([]int, bool) {
	var days []int
	for f := range strings.SplitSeq(text, ",") {
		d, err := strconv.Atoi(f)
		if err != nil || d < 1 || d > 31 {
			return nil, false
		}
		days = append(days, d)
	}
	return days, len(days) > 0
}

// monthSpan reads "D1 HH:MM:SS to D2 HH:MM:SS": a continuous period from
// one day of the month to another, as one recurrence per day. A period
// ending on an earlier day wraps into the next month.
func monthSpan(w *words) ([]firemon.Recurrence, bool) {
	from, ok1 := monthDays(w.next())
	start, ok2 := clockOffset(w.next())
	to := w.next() == "to"
	last, ok3 := monthDays(w.next())
	end, ok4 := clockOffset(w.next())
	if !ok1 || !ok2 || !to || !ok3 || !ok4 || !w.done() || len(from) != 1 || len(last) != 1 {
		return nil, false
	}
	end = min(end+time.Second, 24*time.Hour) // inclusive to the second
	d1, d2 := from[0], last[0]
	if d1 == d2 {
		if end <= start {
			return nil, false // a month-long period: not a form StoneOS writes
		}
		return []firemon.Recurrence{{MonthDays: []int{d1}, Start: start, End: end}}, true
	}
	out := []firemon.Recurrence{{MonthDays: []int{d1}, Start: start, End: 24 * time.Hour}}
	for d := d1%31 + 1; d != d2; d = d%31 + 1 {
		out = append(out, firemon.Recurrence{MonthDays: []int{d}, Start: 0, End: 24 * time.Hour})
	}
	return append(out, firemon.Recurrence{MonthDays: []int{d2}, Start: 0, End: end}), true
}
