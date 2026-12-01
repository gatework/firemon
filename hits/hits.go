package hits

import (
	"cmp"
	"math"
	"slices"
	"time"

	"github.com/gatework/firemon"
)

// Counter is the hit counter of one rule.
type Counter struct {
	// Rule is the rule ID: the StoneOS rule id or the PAN-OS rule name.
	Rule string `json:"rule"`
	Hits uint64 `json:"hits"`
	// FirstHit and LastHit are zero when the device does not report them
	// or the rule never matched.
	FirstHit time.Time `json:"first_hit,omitzero"`
	LastHit  time.Time `json:"last_hit,omitzero"`
	// Reset is when the counter was last reset or the rule last changed,
	// whichever is later; zero when unknown.
	Reset time.Time `json:"reset,omitzero"`
}

// Snapshot is the counters of one firewall read at one instant.
type Snapshot struct {
	Firewall string         `json:"firewall"`
	Vendor   firemon.Vendor `json:"vendor,omitzero"`
	// Host is the physical management address observed live or selected for an import.
	Host string `json:"host,omitempty"`
	// Fingerprint identifies the configuration observed during a live
	// collection or selected for an import. Older exports may omit it.
	Fingerprint string    `json:"fingerprint,omitempty"`
	Taken       time.Time `json:"taken,omitzero"`
	// ImportedAt dates the receipt of a file. It never extends a rule's
	// observation window.
	ImportedAt time.Time `json:"imported_at,omitzero"`
	// Since is when the device started counting (boot, last global reset);
	// zero when unknown. A rule's window starts at the later of Since and
	// its own Reset.
	Since    time.Time `json:"since,omitzero"`
	Counters []Counter `json:"counters"`
	// ExpectedMembers records the physical member names used for a merge.
	ExpectedMembers []string `json:"expected_members,omitempty"`
	// MissingMembers lists expected HA members without attributable evidence.
	MissingMembers []string `json:"missing_members,omitempty"`
	// RosterIncomplete means the available member list omits an unidentified HA peer.
	RosterIncomplete bool `json:"roster_incomplete,omitempty"`
}

// Bind associates an import or collection with a named physical member.
// A conflicting member or vendor cannot be rebound. A historical export
// keeps its original configuration fingerprint.
func (s Snapshot) Bind(member string, vendor firemon.Vendor, fingerprint string) (Snapshot, bool) {
	if (s.Firewall != "" && s.Firewall != member) || (s.Vendor != firemon.VendorUnset && vendor != firemon.VendorUnset && s.Vendor != vendor) {
		return Snapshot{}, false
	}
	s.Firewall = member
	s.Vendor = cmp.Or(s.Vendor, vendor)
	s.Fingerprint = cmp.Or(s.Fingerprint, fingerprint)
	return s, true
}

// MatchesConfig reports whether the snapshot's recorded vendor and
// configuration fingerprint agree with a physical member's configuration.
// An unspecified field supplies no constraint.
func (s Snapshot) MatchesConfig(vendor firemon.Vendor, fingerprint string) bool {
	return (s.Vendor == firemon.VendorUnset || s.Vendor == vendor) && (s.Fingerprint == "" || s.Fingerprint == fingerprint)
}

// SameCounters compares the observation time, windows, roster and counter
// rows. Row order, receipt time, and time-zone spelling carry no evidence.
func (s Snapshot) SameCounters(other Snapshot) bool {
	if !s.Taken.Equal(other.Taken) || !s.Since.Equal(other.Since) || s.RosterIncomplete != other.RosterIncomplete || len(s.Counters) != len(other.Counters) {
		return false
	}
	sorted := func(names []string) []string { return slices.Sorted(slices.Values(names)) }
	if !slices.Equal(sorted(s.ExpectedMembers), sorted(other.ExpectedMembers)) || !slices.Equal(sorted(s.MissingMembers), sorted(other.MissingMembers)) {
		return false
	}
	utc := func(c Counter) Counter {
		c.FirstHit, c.LastHit, c.Reset = c.FirstHit.UTC(), c.LastHit.UTC(), c.Reset.UTC()
		return c
	}
	rows := make(map[Counter]int, len(s.Counters))
	for _, c := range s.Counters {
		rows[utc(c)]++
	}
	for _, c := range other.Counters {
		key := utc(c)
		if rows[key] == 0 {
			return false
		}
		rows[key]--
	}
	return true
}

// Counter returns the counter of a rule, as Indexed().Counter does.
func (s Snapshot) Counter(rule string) (Counter, bool) {
	return s.Indexed().Counter(rule)
}

// Window returns how long the counter of a rule has been observing, as of
// the snapshot; zero when the start is unknown.
func (s Snapshot) Window(rule string) time.Duration {
	c, ok := s.Counter(rule)
	if !ok {
		return 0
	}
	return s.window(c)
}

// Verdict is what the counters say about one rule.
type Verdict uint8

// Verdicts.
const (
	VerdictUnset Verdict = iota
	// VerdictUnknown: no counter for the rule, or a window shorter than
	// asked or of unknown length.
	VerdictUnknown
	// VerdictUnused: no hit over a window at least as long as asked.
	VerdictUnused
	// VerdictUsed: at least one hit.
	VerdictUsed
)

// String returns the verdict name.
func (v Verdict) String() string {
	switch v {
	case VerdictUnset:
		return "unset"
	case VerdictUnknown:
		return "unknown"
	case VerdictUnused:
		return "unused"
	case VerdictUsed:
		return "used"
	default:
		return "invalid"
	}
}

// MarshalText implements encoding.TextMarshaler.
func (v Verdict) MarshalText() ([]byte, error) { return []byte(v.String()), nil }

// Judge tells whether a rule was used, requiring at least minWindow of
// observation before calling it unused.
func (s Snapshot) Judge(rule string, minWindow time.Duration) Verdict {
	return s.Indexed().Judge(rule, minWindow)
}

// Merge combines counters of the expected members by their firewall names.
// Any observed use is evidence. A zero requires that every member observed
// that rule over a shared window. A foreign snapshot cannot supply evidence.
func Merge(firewall string, members []string, snaps ...Snapshot) Snapshot {
	out := Snapshot{Firewall: firewall, ExpectedMembers: slices.Clone(members)}
	observed := make(map[string]Snapshot, len(snaps))
	ambiguous := make(map[string]bool)
	for _, s := range snaps {
		old, ok := observed[s.Firewall]
		switch {
		case !ok || s.Taken.After(old.Taken):
			observed[s.Firewall] = s
			delete(ambiguous, s.Firewall)
		case s.Taken.Equal(old.Taken) && !old.MatchesConfig(cmp.Or(s.Vendor, old.Vendor), cmp.Or(s.Fingerprint, old.Fingerprint)):
			ambiguous[s.Firewall] = true
		case s.Taken.Equal(old.Taken) && !old.SameCounters(s):
			// Conflicting observations for one physical member at the
			// same instant establish use only. Indexed keeps its largest
			// positive count for a rule instead of counting aliases twice.
			old.Counters = append(slices.Clone(old.Counters), s.Counters...)
			old.Counters = slices.DeleteFunc(old.Counters, func(c Counter) bool { return c.Hits == 0 })
			old.RosterIncomplete = old.RosterIncomplete || s.RosterIncomplete
			observed[s.Firewall] = old
		}
	}
	merged := memberCounters{byRule: make(map[string]*ruleTotal)}
	allSince := true
	for _, member := range members {
		s, ok := observed[member]
		if !ok || ambiguous[member] || member == "" || len(s.ExpectedMembers) > 1 || (s.Vendor != firemon.VendorUnset && out.Vendor != firemon.VendorUnset && s.Vendor != out.Vendor) {
			out.MissingMembers = append(out.MissingMembers, member)
			allSince = false
			continue
		}
		delete(observed, member)
		out.Vendor = cmp.Or(out.Vendor, s.Vendor)
		if len(members) == 1 {
			out.Fingerprint = s.Fingerprint
		}
		out.RosterIncomplete = out.RosterIncomplete || s.RosterIncomplete
		if out.Taken.IsZero() || s.Taken.Before(out.Taken) {
			out.Taken = s.Taken
		}
		allSince = allSince && !s.Since.IsZero()
		out.Since = latest(out.Since, s.Since)
		merged.add(s)
	}
	if !allSince {
		out.Since = time.Time{}
	}
	for _, r := range merged.order {
		m := merged.byRule[r]
		if m.counter.Hits > 0 || (m.covered == len(members) && out.window(m.counter) > 0) {
			out.Counters = append(out.Counters, m.counter)
		}
	}
	return out
}

// memberCounters sums positive evidence and counts independent, attributable
// observation windows for each rule.
type memberCounters struct {
	byRule map[string]*ruleTotal
	order  []string
}

type ruleTotal struct {
	counter Counter
	covered int
}

func (x *memberCounters) add(s Snapshot) {
	index := s.Indexed()
	for i, c := range s.Counters {
		if index.at[c.Rule] != i {
			continue
		}
		m := x.byRule[c.Rule]
		if m == nil {
			m = &ruleTotal{counter: Counter{Rule: c.Rule}}
			x.byRule[c.Rule] = m
			x.order = append(x.order, c.Rule)
		}
		if s.window(c) > 0 && !s.RosterIncomplete && len(s.MissingMembers) == 0 {
			m.covered++
		}
		total := &m.counter
		total.Hits += min(c.Hits, math.MaxUint64-total.Hits)
		total.LastHit = latest(total.LastHit, c.LastHit)
		total.Reset = latest(total.Reset, latest(s.Since, c.Reset))
		if !c.FirstHit.IsZero() && (total.FirstHit.IsZero() || c.FirstHit.Before(total.FirstHit)) {
			total.FirstHit = c.FirstHit
		}
	}
}

func latest(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

// Index answers counter lookups for many rules in constant time.
type Index struct {
	snap Snapshot
	at   map[string]int
}

// Indexed returns an index of the snapshot's counters.
func (s Snapshot) Indexed() Index {
	at := make(map[string]int, len(s.Counters))
	for i, c := range s.Counters {
		if c.Rule == "" {
			at[c.Rule] = -1
			continue
		}
		previous, duplicate := at[c.Rule]
		switch {
		case !duplicate:
			at[c.Rule] = i
		case c.Hits > 0 && (previous < 0 || c.Hits > s.Counters[previous].Hits):
			// Repeated rows for one physical member establish at most
			// the largest observed count. They are not independent.
			at[c.Rule] = i
		case previous >= 0 && s.Counters[previous].Hits == 0:
			at[c.Rule] = -1 // no unique zero observation
		}
	}
	return Index{snap: s, at: at}
}

// Counter returns the counter of a rule.
func (x Index) Counter(rule string) (Counter, bool) {
	i, ok := x.at[rule]
	if !ok || i < 0 {
		return Counter{}, false
	}
	return x.snap.Counters[i], true
}

// Judge is Snapshot.Judge through the index.
func (x Index) Judge(rule string, minWindow time.Duration) Verdict {
	c, ok := x.Counter(rule)
	switch {
	case !ok:
		return VerdictUnknown
	case c.Hits > 0:
		return VerdictUsed
	case minWindow > 0 && !x.snap.RosterIncomplete && len(x.snap.MissingMembers) == 0 && x.snap.window(c) >= minWindow:
		return VerdictUnused
	default:
		return VerdictUnknown
	}
}

// window is how long counter c has observed as of the snapshot.
func (s Snapshot) window(c Counter) time.Duration {
	start := latest(s.Since, c.Reset)
	if start.IsZero() || !s.Taken.After(start) {
		return 0
	}
	if c.Hits == 0 && !latest(c.FirstHit, c.LastHit).Before(start) {
		return 0 // a recorded hit contradicts zero over this window
	}
	return s.Taken.Sub(start)
}
