package firemon

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// ErrScheduleProof reports that the instants a proof needs cannot be
// enumerated: the requested schedule is unknown, unmodelled, never active
// again, or the enumeration exceeds its bound.
var ErrScheduleProof = errors.New("firemon: schedule cannot be proved")

// maxPolicyInstants bounds the candidate instants PolicyTimes examines.
const maxPolicyInstants = 1 << 17

// PolicyTimes returns instants, from at on, that together take every
// combination of activity the timed rules will have from at on: evaluating
// the policy at each of them covers every future instant. With schedule
// set, only instants at which that named schedule of fw is active count,
// and at least one must exist. The first instant is the earliest.
//
// The rules may belong to other firewalls (a proof compares two
// configurations): each is read through its own schedule, validity window
// and time zone. An unmodelled schedule is a possible match throughout
// the validity window, so the window still splits time.
func (fw *Firewall) PolicyTimes(at time.Time, schedule string, timed []*SecurityRule) ([]time.Time, error) {
	if schedule != "" && fw.TimeZoneFallback() || slices.ContainsFunc(timed, func(r *SecurityRule) bool { return r.clockUnknown }) {
		return nil, fmt.Errorf("%w: device time zone is unknown", ErrScheduleProof)
	}
	loc := cmpLoc(fw.loc)
	var want *Schedule
	if schedule != "" {
		i := slices.IndexFunc(fw.cfg.Schedules, func(s Schedule) bool { return s.Name == schedule })
		if i < 0 {
			return nil, fmt.Errorf("%w: schedule %q is not defined", ErrScheduleProof, schedule)
		}
		if s := fw.cfg.Schedules[i]; s.Unsupported != "" {
			return nil, fmt.Errorf("%w: schedule %q: %s", ErrScheduleProof, schedule, s.Unsupported)
		}
		want = &fw.cfg.Schedules[i]
	}
	candidates, err := policyBoundaries(at, loc, want, timed)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []time.Time
	var sig strings.Builder
	for _, t := range candidates {
		if want != nil && !want.ActiveAt(t.In(loc)) {
			continue
		}
		sig.Reset()
		for _, r := range timed {
			if !r.InactiveAt(t) {
				sig.WriteByte('1')
			} else {
				sig.WriteByte('0')
			}
		}
		if key := sig.String(); !seen[key] {
			seen[key] = true
			out = append(out, t)
		}
	}
	if want != nil && len(out) == 0 {
		return nil, fmt.Errorf("%w: schedule %q is not active again after %s", ErrScheduleProof, schedule, at.Format(time.RFC3339))
	}
	return out, nil
}

// timeSource is one schedule or validity window and the zone it is read in.
type timeSource struct {
	loc      *time.Location
	windows  []TimeWindow
	schedule *Schedule
}

// timeSources returns the schedules and windows that decide activity: the
// requested schedule and each timed rule's own. Unmodelled schedules are
// undecidable at every instant and contribute no boundary.
func timeSources(loc *time.Location, want *Schedule, timed []*SecurityRule) []timeSource {
	var out []timeSource
	if want != nil {
		out = append(out, timeSource{loc: loc, windows: want.Windows, schedule: want})
	}
	for _, r := range timed {
		src := timeSource{loc: cmpLoc(r.loc), schedule: r.schedule}
		if w := r.definition().Window; w != (TimeWindow{}) {
			src.windows = []TimeWindow{w}
		}
		if src.schedule != nil {
			if src.schedule.Unsupported != "" {
				src.schedule = nil
			} else {
				src.windows = append(src.windows, src.schedule.Windows...)
			}
		}
		out = append(out, src)
	}
	return out
}

// instants collects candidate instants after a start, within a bound.
type instants struct {
	after time.Time
	out   []time.Time
	days  int
}

func (in *instants) add(t time.Time) error {
	if !t.After(in.after) {
		return nil
	}
	if len(in.out) >= maxPolicyInstants {
		return fmt.Errorf("%w: more than %d candidate instants", ErrScheduleProof, maxPolicyInstants)
	}
	in.out = append(in.out, t)
	return nil
}

// policyBoundaries splits time at absolute window edges. Inside each
// interval only wall-clock recurrences can change activity.
func policyBoundaries(at time.Time, loc *time.Location, want *Schedule, timed []*SecurityRule) ([]time.Time, error) {
	sources := timeSources(loc, want, timed)
	in := &instants{after: at, out: []time.Time{at}}
	for _, src := range sources {
		for _, w := range src.windows {
			for _, t := range []time.Time{w.Start, w.End} {
				if !t.IsZero() {
					if err := in.add(t); err != nil {
						return nil, err
					}
				}
			}
		}
	}
	slices.SortFunc(in.out, time.Time.Compare)
	in.out = slices.CompactFunc(in.out, time.Time.Equal)
	cal, err := newPolicyCalendar(at, sources)
	if err != nil {
		return nil, err
	}
	if len(cal.edges) == 0 {
		return in.out, nil
	}
	needed := cal.dayCount()
	anchors := in.out
	for i, start := range anchors {
		var until time.Time
		if i+1 < len(anchors) {
			until = anchors[i+1]
		}
		if err := cal.collect(in, start, until, needed); err != nil {
			return nil, err
		}
	}
	slices.SortFunc(in.out, time.Time.Compare)
	return slices.CompactFunc(in.out, time.Time.Equal), nil
}

// cmpLoc is loc, or UTC when nil.
func cmpLoc(loc *time.Location) *time.Location {
	if loc == nil {
		return time.UTC
	}
	return loc
}
