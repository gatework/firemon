package design

import (
	"errors"
	"slices"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
)

// validateSchedule requires a provable remaining window, even if access is
// already open and no new rule needs a schedule.
func validateSchedule(fw *firemon.Firewall, name string, at time.Time) error {
	if name == "" {
		return nil
	}
	_, err := fw.PolicyTimes(at, name, nil)
	return err
}

// normalizeExpiry checks the remaining window against the device's precision.
func (p *Planner) normalizeExpiry(intent *Intent, at time.Time) string {
	if intent.Until.IsZero() {
		return ""
	}
	if p.fw.TimeZoneFallback() {
		return "the device time zone is not established"
	}
	if !at.Before(intent.Until) {
		return "the requested access has expired"
	}
	precision := time.Minute
	if p.caps.RuleWindows {
		precision = time.Second
	}
	if !intent.Until.Equal(intent.Until.Truncate(precision)) {
		return "the device cannot represent the exact expiry"
	}
	intent.Until = intent.Until.In(p.fw.Location())
	return ""
}

// temporary picks the device representation of an expiry while keeping the original intent intact.
func (p *Planner) temporary(intent Intent, at time.Time) (Intent, []Change, error) {
	if err := validateSchedule(p.fw, intent.Schedule, at); err != nil {
		return intent, nil, err
	}
	if !intent.Until.IsZero() && intent.Schedule != "" {
		return intent, nil, errors.New("a schedule with a separate expiry needs review")
	}
	var until []Change
	if !intent.Until.IsZero() && !p.caps.RuleWindows && intent.Schedule == "" {
		// The vendor's rules carry no validity window: a one-time schedule
		// ends the access instead.
		s := untilSchedule(at.In(p.fw.Location()), intent.Until)
		if existing, exists := p.scheduleNamed(s.Name); exists {
			if existing.Unsupported != "" || len(existing.Recurrences) != 0 || len(existing.Windows) != 1 ||
				!existing.Windows[0].Contains(at) || !existing.Windows[0].End.Equal(intent.Until) {
				return intent, nil, errors.New("the existing temporary schedule has a different validity window")
			}
		} else {
			until = append(until, AddSchedule{Schedule: s})
		}
		intent.Schedule = s.Name
	}
	return intent, until, nil
}

// engine evaluates fw for intent over the period the access must hold:
// from now on, within the intent's schedule and before its end. A timed
// rule that is in force only part of that period counts against the
// access: such a deny blocks it and such a permit does not grant it.
func (p *Planner) engine(fw *firemon.Firewall, intent Intent) *query.Engine {
	at := p.now()
	return query.New(fw, query.Options{
		Now: p.now, Schedules: query.ScheduleWorstCase,
		Activity: activities(fw, intent, at),
	})
}

// activities classifies every timed rule of fw over the period of intent.
// A rule whose activity cannot be proved is partial.
func activities(fw *firemon.Firewall, intent Intent, at time.Time) func(*firemon.SecurityRule) query.Activity {
	schedule := intent.Schedule
	if schedule != "" && !hasSchedule(fw, schedule) && !intent.Until.IsZero() {
		// The one-time schedule of a temporary access is not created
		// yet: the period is bounded by Until alone.
		schedule = ""
	}
	type period struct {
		schedule string
		window   firemon.TimeWindow
	}
	// A device often binds the same schedule to many rules. Their
	// activities coincide when their absolute windows also match.
	periods := make(map[period]query.Activity)
	out := map[*firemon.SecurityRule]query.Activity{}
	for _, r := range fw.Rules() {
		if r.Ignored() || !r.Scheduled() {
			continue
		}
		spec := r.Spec()
		key := period{schedule: spec.Schedule, window: spec.Window}
		a, ok := periods[key]
		if !ok {
			a = activity(fw, r, schedule, intent.Until, at)
			periods[key] = a
		}
		out[r] = a
	}
	return func(r *firemon.SecurityRule) query.Activity { return out[r] }
}

func activity(fw *firemon.Firewall, r *firemon.SecurityRule, schedule string, until, at time.Time) query.Activity {
	times, err := fw.PolicyTimes(at, schedule, []*firemon.SecurityRule{r})
	if err != nil || slices.ContainsFunc(r.Issues(), func(i firemon.Issue) bool { return i.Kind == firemon.IssueKindSchedule }) {
		return query.ActivityPartial
	}
	var active, inactive bool
	for _, t := range times {
		if !until.IsZero() && !t.Before(until) {
			continue
		}
		if r.ActiveAt(t) {
			active = true
		} else {
			inactive = true
		}
	}
	switch {
	case active && !inactive:
		return query.ActivityAlways
	case inactive && !active:
		return query.ActivityNever
	}
	return query.ActivityPartial
}

func hasSchedule(fw *firemon.Firewall, name string) bool {
	return slices.ContainsFunc(fw.Config().Schedules, func(s firemon.Schedule) bool { return s.Name == name })
}

// untilSchedule is the one-time schedule from now to until, named after
// its end so that requests ending the same day share it.
func untilSchedule(now, until time.Time) firemon.Schedule {
	return firemon.Schedule{
		Name:        "Until-" + until.Format("20060102-1504"),
		Description: "firemon: temporary access until " + until.Format("2006-01-02 15:04"),
		Windows:     []firemon.TimeWindow{{Start: now.Truncate(time.Minute), End: until}},
	}
}

// scheduleNamed returns the schedule of the configuration with name.
func (p *Planner) scheduleNamed(name string) (firemon.Schedule, bool) {
	for _, s := range p.fw.Config().Schedules {
		if s.Name == name {
			return s, true
		}
	}
	return firemon.Schedule{}, false
}
