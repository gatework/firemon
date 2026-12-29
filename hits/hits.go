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
	// ResetConflict prevents an inconsistent reset from falling back to Since.
	ResetConflict bool `json:"reset_conflict,omitempty"`
}

// Snapshot is the counters of one firewall read at one instant.
type Snapshot struct {
	Firewall string         `json:"firewall"`
	Vendor   firemon.Vendor `json:"vendor,omitzero"`
	// Host is the physical management address observed live or selected for an import.
	Host string `json:"host,omitempty"`
	// VirtualSystem records the observed policy namespace using Config's
	// convention. Empty means the default; nil means the source omitted it.
	VirtualSystem *string `json:"virtual_system,omitempty"`
	// Fingerprint identifies the configuration observed during a live
	// collection or selected for an import. Older exports may omit it.
	Fingerprint string    `json:"fingerprint,omitempty"`
	Taken       time.Time `json:"taken,omitzero"`
	// LatestTaken is the latest contributing member observation when it
	// differs from the end of the common HA window in Taken.
	LatestTaken time.Time `json:"latest_taken,omitzero"`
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
	// FutureMembers lists members with observations beyond the review time.
	FutureMembers []string `json:"future_members,omitempty"`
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

// MatchesVirtualSystem checks a counter export against the policy namespace under review.
func (s Snapshot) MatchesVirtualSystem(scope string) bool {
	return s.VirtualSystem == nil || *s.VirtualSystem == scope
}

// CompatiblePolicy reports whether both observations can refer to the same
// vendor, configuration and virtual system given the fields they recorded.
func (s Snapshot) CompatiblePolicy(other Snapshot) bool {
	return s.MatchesConfig(cmp.Or(other.Vendor, s.Vendor), cmp.Or(other.Fingerprint, s.Fingerprint)) &&
		(other.VirtualSystem == nil || s.MatchesVirtualSystem(*other.VirtualSystem))
}

// ObservedAfter reports whether this collection includes evidence later than at.
func (s Snapshot) ObservedAfter(at time.Time) bool {
	return s.Taken.After(at) || s.LatestTaken.After(at)
}

// SameCounters compares the observation time, windows, roster and counter
// rows. Row order, receipt time, and time-zone spelling carry no evidence.
func (s Snapshot) SameCounters(other Snapshot) bool {
	if !s.Taken.Equal(other.Taken) || !s.LatestTaken.Equal(other.LatestTaken) || !s.Since.Equal(other.Since) || s.RosterIncomplete != other.RosterIncomplete || len(s.Counters) != len(other.Counters) {
		return false
	}
	sorted := func(names []string) []string { return slices.Sorted(slices.Values(names)) }
	if !slices.Equal(sorted(s.ExpectedMembers), sorted(other.ExpectedMembers)) || !slices.Equal(sorted(s.MissingMembers), sorted(other.MissingMembers)) || !slices.Equal(sorted(s.FutureMembers), sorted(other.FutureMembers)) {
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
	return MergeAt(time.Now(), firewall, members, snaps...)
}

// MergeAt combines member observations available at the review instant.
// A future observation is excluded before choosing the latest usable one
// for its member, so it cannot extend another member's observation window.
func MergeAt(at time.Time, firewall string, members []string, snaps ...Snapshot) Snapshot {
	out := Snapshot{Firewall: firewall, ExpectedMembers: slices.Clone(members)}
	observed, ambiguous, future := latestObservations(at, snaps)
	seenHosts := map[string]bool{}
	merged := memberCounters{byRule: make(map[string]*ruleTotal)}
	allSince := true
	for _, member := range members {
		if future[member] {
			out.FutureMembers = append(out.FutureMembers, member)
		}
		s, ok := observed[member]
		host := firemon.ManagementHost(s.Host)
		if !ok || ambiguous[member] || !s.matchesMember(member, out) || seenHosts[host] {
			out.MissingMembers = append(out.MissingMembers, member)
			allSince = false
			continue
		}
		delete(observed, member)
		if host != "" {
			seenHosts[host] = true
		}
		out.Vendor = cmp.Or(out.Vendor, s.Vendor)
		if out.VirtualSystem == nil && s.VirtualSystem != nil {
			scope := *s.VirtualSystem
			out.VirtualSystem = &scope
		}
		if len(members) == 1 {
			out.Fingerprint, out.Host = s.Fingerprint, host
		}
		out.RosterIncomplete = out.RosterIncomplete || s.RosterIncomplete
		out.LatestTaken = latest(out.LatestTaken, latest(s.LatestTaken, s.Taken))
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
	if out.LatestTaken.Equal(out.Taken) {
		out.LatestTaken = time.Time{}
	}
	for _, r := range merged.order {
		m := merged.byRule[r]
		if m.counter.Hits > 0 || (m.covered == len(members) && out.window(m.counter) > 0) {
			out.Counters = append(out.Counters, m.counter)
		}
	}
	return out
}

func latestObservations(at time.Time, snaps []Snapshot) (map[string]Snapshot, map[string]bool, map[string]bool) {
	observed := make(map[string]Snapshot, len(snaps))
	ambiguous := make(map[string]bool)
	future := make(map[string]bool)
	for _, s := range snaps {
		if s.ObservedAfter(at) {
			future[s.Firewall] = true
			continue
		}
		old, ok := observed[s.Firewall]
		if ok && s.Taken.Equal(old.Taken) && old.sameOrigin(s) {
			// A duplicate with fewer recorded fields must not erase the scope.
			old.VirtualSystem = cmp.Or(old.VirtualSystem, s.VirtualSystem)
			old.Host = cmp.Or(old.Host, s.Host)
			old.Fingerprint = cmp.Or(old.Fingerprint, s.Fingerprint)
			old.Vendor = cmp.Or(old.Vendor, s.Vendor)
			observed[s.Firewall] = old
		}
		switch {
		case !ok || s.Taken.After(old.Taken):
			observed[s.Firewall] = s
			delete(ambiguous, s.Firewall)
		case s.Taken.Equal(old.Taken) && !old.sameOrigin(s):
			ambiguous[s.Firewall] = true
		case s.Taken.Equal(old.Taken) && !old.SameCounters(s):
			// Conflicting observations for one physical member at the
			// same instant establish use only. Indexed keeps its largest
			// positive count for a rule instead of counting aliases twice.
			if !old.Since.Equal(s.Since) {
				old.Since = time.Time{}
			}
			old.LatestTaken = latest(old.LatestTaken, s.LatestTaken)
			old.Counters = append(slices.Clone(old.Counters), s.Counters...)
			old.Counters = slices.DeleteFunc(old.Counters, func(c Counter) bool { return c.Hits == 0 })
			old.RosterIncomplete = old.RosterIncomplete || s.RosterIncomplete
			observed[s.Firewall] = old
		}
	}
	return observed, ambiguous, future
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
		c = index.counterAt(i)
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
		if total.ResetConflict || c.ResetConflict {
			total.ResetConflict, total.Reset = true, time.Time{}
		} else {
			total.Reset = latest(total.Reset, latest(s.Since, c.Reset))
		}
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
	ties map[int]Counter
}

// Indexed returns an index of the snapshot's counters.
func (s Snapshot) Indexed() Index {
	at := make(map[string]int, len(s.Counters))
	var ties map[int]Counter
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
			delete(ties, previous)
			at[c.Rule] = i
		case c.Hits > 0 && c.Hits == s.Counters[previous].Hits:
			// Store only tied maxima, preserving the raw rows. A larger
			// count later in the input supersedes all earlier ties.
			if ties == nil {
				ties = make(map[int]Counter)
			}
			merged, ok := ties[previous]
			if !ok {
				merged = s.Counters[previous]
			}
			agreeTimes(&merged, c)
			ties[previous] = merged
		case previous >= 0 && s.Counters[previous].Hits == 0:
			at[c.Rule] = -1 // no unique zero observation
		}
	}
	return Index{snap: s, at: at, ties: ties}
}

func agreeTimes(dst *Counter, c Counter) {
	if !dst.FirstHit.Equal(c.FirstHit) {
		dst.FirstHit = time.Time{}
	}
	if !dst.LastHit.Equal(c.LastHit) {
		dst.LastHit = time.Time{}
	}
	if dst.ResetConflict || c.ResetConflict || !dst.Reset.Equal(c.Reset) {
		dst.ResetConflict, dst.Reset = true, time.Time{}
	}
}

// Counter returns the counter of a rule.
func (x Index) Counter(rule string) (Counter, bool) {
	i, ok := x.at[rule]
	if !ok || i < 0 {
		return Counter{}, false
	}
	return x.counterAt(i), true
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

func (x Index) counterAt(i int) Counter {
	if c, ok := x.ties[i]; ok {
		return c
	}
	return x.snap.Counters[i]
}

// matchesMember rules out counter collections previously merged under a
// different identity or policy namespace.
func (s Snapshot) matchesMember(member string, out Snapshot) bool {
	return member != "" && (len(s.ExpectedMembers) == 0 || len(s.ExpectedMembers) == 1 && s.ExpectedMembers[0] == member) &&
		(out.VirtualSystem == nil || s.MatchesVirtualSystem(*out.VirtualSystem)) &&
		(s.Vendor == firemon.VendorUnset || out.Vendor == firemon.VendorUnset || out.Vendor == s.Vendor)
}

func (s Snapshot) sameOrigin(other Snapshot) bool {
	return s.CompatiblePolicy(other) && (s.Host == "" || other.Host == "" || firemon.ManagementHost(s.Host) == firemon.ManagementHost(other.Host))
}

// window is how long counter c has observed as of the snapshot.
func (s Snapshot) window(c Counter) time.Duration {
	if c.ResetConflict {
		return 0
	}
	start := latest(s.Since, c.Reset)
	if start.IsZero() || !s.Taken.After(start) {
		return 0
	}
	if c.Hits == 0 && !latest(c.FirstHit, c.LastHit).Before(start) {
		return 0 // a recorded hit contradicts zero over this window
	}
	return s.Taken.Sub(start)
}
