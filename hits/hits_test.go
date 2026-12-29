package hits_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/hits"
)

var day = 24 * time.Hour

func TestJudge(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	s := hits.Snapshot{Taken: now, Since: now.Add(-90 * day), Counters: []hits.Counter{
		{Rule: "used", Hits: 3},
		{Rule: "idle"},
		{Rule: "changed-lately", Reset: now.Add(-5 * day)},
	}}
	for rule, want := range map[string]hits.Verdict{
		"used": hits.VerdictUsed, "idle": hits.VerdictUnused, "changed-lately": hits.VerdictUnknown, "missing": hits.VerdictUnknown,
	} {
		if got := s.Judge(rule, 30*day); got != want {
			t.Errorf("%s: %s, want %s", rule, got, want)
		}
	}
	if (hits.Snapshot{Taken: now, Counters: []hits.Counter{{Rule: "x"}}}).Judge("x", 30*day) != hits.VerdictUnknown {
		t.Error("an unknown window never proves a rule unused")
	}
	s.RosterIncomplete = true
	if s.Judge("used", day) != hits.VerdictUsed || s.Judge("idle", day) != hits.VerdictUnknown {
		t.Error("a single member of an unknown HA roster can establish use only")
	}
}

func TestMerge_HAMembers(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	a := hits.Snapshot{Taken: now, Since: now.Add(-60 * day), Counters: []hits.Counter{{Rule: "1", Hits: 0}, {Rule: "2", Hits: 5, LastHit: now.Add(-day)}}}
	b := hits.Snapshot{Taken: now.Add(-time.Hour), Since: now.Add(-40 * day), Counters: []hits.Counter{{Rule: "1", Hits: 2, LastHit: now.Add(-2 * day)}, {Rule: "3"}}}
	a.Firewall, b.Firewall = "primary", "standby"
	members := []string{a.Firewall, b.Firewall}
	m := hits.Merge("cluster", members, a, b)
	if c, _ := m.Counter("1"); c.Hits != 2 || !c.LastHit.Equal(now.Add(-2*day)) {
		t.Fatalf("rule 1 %+v: the standby member's hits count", c)
	}
	if !m.Since.Equal(now.Add(-40*day)) || !m.Taken.Equal(now.Add(-time.Hour)) || len(m.Counters) != 2 {
		t.Fatalf("merged %+v: the window is what every member observed; rule 3 (one member, no hit) is left out", m)
	}
	if m.Judge("3", 30*day) != hits.VerdictUnknown {
		t.Fatal("a rule one member did not report is not judged unused")
	}
	future := b
	future.Taken = now.Add(60 * day)
	future.Counters = []hits.Counter{{Rule: "1"}, {Rule: "3", Hits: 9}}
	asOf := hits.MergeAt(now, "cluster", members, a, future)
	if !slices.Equal(asOf.FutureMembers, []string{b.Firewall}) || !slices.Equal(asOf.MissingMembers, []string{b.Firewall}) ||
		asOf.Judge("1", day) != hits.VerdictUnknown || asOf.Judge("3", day) != hits.VerdictUnknown || asOf.Judge("2", day) != hits.VerdictUsed {
		t.Fatalf("a later HA observation affected an earlier review: %+v", asOf)
	}
	if past := hits.MergeAt(now, "cluster", members, a, future, b); len(past.MissingMembers) != 0 || past.Judge("1", day) != hits.VerdictUsed {
		t.Fatalf("a later observation displaced a valid member collection: %+v", past)
	}
	b.Counters = []hits.Counter{{Rule: "1"}}
	if got := hits.Merge("cluster", members, a, b).Judge("1", 30*day); got != hits.VerdictUnused {
		t.Fatalf("all members observed zero over the same window: %v", got)
	}
	partial := hits.Merge("cluster", members, a)
	if partial.Judge("1", day) != hits.VerdictUnknown || partial.Judge("2", day) != hits.VerdictUsed || len(partial.MissingMembers) != 1 {
		t.Fatalf("missing member: %+v", partial)
	}
	b.Since = time.Time{}
	if got := hits.Merge("cluster", members, a, b).Judge("1", day); got != hits.VerdictUnknown {
		t.Fatalf("one member has no window: %v", got)
	}
	b.Counters[0].Reset = now.Add(-5 * day)
	if got := hits.Merge("cluster", members, a, b).Judge("1", day); got != hits.VerdictUnused {
		t.Fatalf("per-rule reset supplies the missing member's window: %v", got)
	}
	b.Taken = a.Since.Add(-day)
	b.Counters[0].Reset = b.Taken.Add(-10 * day)
	if got := hits.Merge("cluster", members, a, b).Judge("1", day); got != hits.VerdictUnknown {
		t.Fatalf("members observed disjoint windows: %v", got)
	}
	b.Firewall = "another-firewall"
	b.Counters[0].Hits = 7
	if got := hits.Merge("cluster", members, a, b).Judge("1", day); got != hits.VerdictUnknown {
		t.Fatalf("a foreign snapshot cannot testify for the missing standby: %v", got)
	}
}

func TestDecode_CSV(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	s, err := hits.Decode(strings.NewReader("rule,hits,last_hit\n13,42,2026-11-17T08:00:00Z\n15,0,\n"), now, now.Add(-60*day))
	if err != nil {
		t.Fatal(err)
	}
	if s.Judge("15", 30*day) != hits.VerdictUnused || s.Judge("13", 30*day) != hits.VerdictUsed {
		t.Fatalf("decoded %+v", s)
	}
	if _, err := hits.Decode(strings.NewReader("name,count\nx,1\n"), now, now); err == nil {
		t.Fatal("columns are required")
	}
	const mixed = "rule,hits,taken\na,0,\nb,9,2026-11-18T00:00:00Z\n"
	for _, bound := range []time.Time{{}, now.Add(time.Hour)} {
		if _, err := hits.Decode(strings.NewReader(mixed), bound, now.Add(-60*day)); !errors.Is(err, hits.ErrFormat) {
			t.Errorf("row without its own collection time borrowed another row's: %v", err)
		}
	}
	if s, err := hits.Decode(strings.NewReader(mixed), now, now.Add(-60*day)); err != nil || s.Judge("a", 30*day) != hits.VerdictUnused {
		t.Errorf("known common observation interval: %v %v", s, err)
	}
}

func TestDecodeRequiresExplicitCounts(t *testing.T) {
	t.Parallel()
	for _, row := range []string{`{"rule":"web"}`, `{"rule":"web","hits":null}`, `{"hits":0}`, `{"rule":"web","hits":9,"Hits":0}`, `{"rule":"web","hits":9,"hit\u017f":0}`} {
		_, err := hits.Decode(strings.NewReader(`{"counters":[`+row+`]}`), time.Time{}, time.Time{})
		if !errors.Is(err, hits.ErrFormat) {
			t.Errorf("counter %s: got %v, want ErrFormat", row, err)
		}
	}
	for _, data := range []string{`{}`, `{"counters":null}`, `{"counters":[{"rule":"web","hits":9}],"counters":[]}`} {
		if _, err := hits.Decode(strings.NewReader(data), time.Time{}, time.Time{}); !errors.Is(err, hits.ErrFormat) {
			t.Errorf("snapshot %s: got %v, want ErrFormat", data, err)
		}
	}
	if _, err := hits.Decode(strings.NewReader(`{"counters":[]}`), time.Time{}, time.Time{}); err != nil {
		t.Fatalf("explicit empty collection: %v", err)
	}
	empty, err := json.Marshal(hits.Snapshot{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hits.Decode(bytes.NewReader(empty), time.Time{}, time.Time{}); err != nil {
		t.Fatalf("empty collection round trip: %v", err)
	}
}

func TestRepeatedRowsCountOncePerMember(t *testing.T) {
	t.Parallel()
	now := time.Unix(2_000_000, 0)
	s := hits.Snapshot{Firewall: "primary", Since: now.Add(-3 * day), Taken: now, Counters: []hits.Counter{
		{Rule: "used"}, {Rule: "used", Hits: 7}, {Rule: "used", Hits: 7},
		{Rule: "idle"}, {Rule: "idle"},
		{Rule: "conflict", LastHit: now.Add(-day)}, {Rule: "reset", Reset: now.Add(-2 * day), LastHit: now.Add(-3 * day)},
	}}
	for _, snap := range []hits.Snapshot{s, hits.Merge("pair", []string{s.Firewall}, s)} {
		c, ok := snap.Counter("used")
		if !ok || c.Hits != 7 || snap.Judge("used", day) != hits.VerdictUsed {
			t.Errorf("repeated positive rows: counter %+v, present %t", c, ok)
		}
		if snap.Judge("idle", day) != hits.VerdictUnknown || snap.Window("idle") != 0 {
			t.Error("duplicate zero rows have no unique observation window")
		}
		if snap.Judge("conflict", day) != hits.VerdictUnknown || snap.Judge("reset", day) != hits.VerdictUnused {
			t.Error("a reported hit inside the observation window contradicts zero")
		}
	}
	alias := s
	alias.Counters = []hits.Counter{{Rule: "used", Hits: 11}, {Rule: "new-zero"}}
	for _, observations := range [][]hits.Snapshot{{s, alias}, {alias, s}} {
		m := hits.Merge("pair", []string{s.Firewall}, observations...)
		if c, ok := m.Counter("used"); !ok || c.Hits != 11 || m.Judge("new-zero", day) != hits.VerdictUnknown {
			t.Fatalf("conflicting simultaneous aliases: %+v", m)
		}
	}
	s.Fingerprint, alias.Fingerprint = "first", "second"
	m := hits.Merge("pair", []string{s.Firewall}, s, alias)
	if !slices.Equal(m.MissingMembers, []string{s.Firewall}) || m.Judge("used", day) != hits.VerdictUnknown {
		t.Fatalf("one physical member reported two versions at the same instant: %+v", m)
	}
}

func TestCountersForIndependentMemberPolicies(t *testing.T) {
	t.Parallel()
	model := func(host, addr string) *firemon.Firewall {
		t.Helper()
		fw, err := firemon.Compile(&firemon.Config{
			Vendor: firemon.VendorPaloAlto, Hostname: host,
			Addresses: []firemon.Address{{Name: "server", Entries: []firemon.AddressEntry{firemon.HostEntry(netip.MustParseAddr(addr))}}},
			Rules: []firemon.SecurityRuleSpec{
				{ID: "changed", Action: firemon.ActionDeny, Destination: []firemon.AddressRef{firemon.NamedAddress("server")}},
				{ID: "unchanged", Action: firemon.ActionPermit, Destination: []firemon.AddressRef{
					firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr("192.0.2.30"))),
				}},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return fw
	}
	member := model("standby", "192.0.2.10")
	s := hits.Snapshot{Fingerprint: member.Fingerprint(), Counters: []hits.Counter{{Rule: "changed", Hits: 21}, {Rule: "unchanged", Hits: 8}}}
	if c := s.CountersFor(member, model("primary", "192.0.2.10")); !slices.Equal(c, s.Counters) {
		t.Fatalf("equivalent member policies lost counts: %+v", c)
	}
	if c := s.CountersFor(member, model("primary", "192.0.2.20")); !slices.Equal(c, s.Counters[1:]) {
		t.Fatalf("counts with a changed referenced object: %+v", c)
	}
	scoped := member.Config()
	scoped.VirtualSystem = "vsys2"
	other, err := firemon.Compile(scoped)
	if err != nil {
		t.Fatal(err)
	}
	if counters := s.CountersFor(member, other); len(counters) != 0 {
		t.Fatalf("same rule name in a different virtual system: %+v", counters)
	}
	// On standby the earlier deny takes all traffic of "unchanged".
	// Only a member with the same effective traffic can corroborate zero.
	primary, standby := model("primary", "192.0.2.10"), model("standby", "192.0.2.30")
	end := time.Unix(10_000_000, 0)
	a := hits.Snapshot{Firewall: "primary", Taken: end, Since: end.Add(-90 * day), Counters: []hits.Counter{{Rule: "unchanged"}}}
	b := a
	b.Firewall = "standby"
	b.Counters = b.CountersFor(standby, primary)
	merged := hits.Merge("pair", []string{"primary", "standby"}, a, b)
	if got := merged.Judge("unchanged", 30*day); got != hits.VerdictUnknown {
		t.Fatalf("overlapping predecessor changed the reviewed rule's effective traffic: %s", got)
	}
}

func TestMergePreservesPolicyScope(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	scope, other := "vsys2", "vsys3"
	a := hits.Snapshot{Firewall: "a", VirtualSystem: &scope, Taken: now, Since: now.Add(-60 * day), Counters: []hits.Counter{{Rule: "wide"}}}
	b := a
	b.Firewall = "b"
	roster := []string{"a", "b"}
	merged := hits.MergeAt(now, "lab", roster, a, b)
	if merged.MatchesVirtualSystem(other) || merged.Judge("wide", 30*day) != hits.VerdictUnused {
		t.Fatalf("scope lost on merge: %+v", merged)
	}
	b.VirtualSystem = &other
	b.Counters = []hits.Counter{{Rule: "wide", Hits: 2}}
	merged = hits.MergeAt(now, "lab", roster, a, b)
	if !slices.Equal(merged.MissingMembers, []string{"b"}) || merged.Judge("wide", 30*day) != hits.VerdictUnknown {
		t.Fatalf("conflicting namespace contributed: %+v", merged)
	}
	duplicate := a
	duplicate.VirtualSystem = nil
	if hits.MergeAt(now, "lab", roster[:1], duplicate, a).MatchesVirtualSystem(other) {
		t.Fatal("unscoped duplicate erased the scope")
	}
}

func TestMergeRejectsConflictingPhysicalMembers(t *testing.T) {
	t.Parallel()
	at := time.Unix(10_000_000, 0)
	a := hits.Snapshot{Taken: at, Since: at.Add(-90 * day), Firewall: "primary", Host: "192.0.2.11", Counters: []hits.Counter{{Rule: "r"}}}
	b := a
	b.Firewall, b.Host = "standby", "::ffff:192.0.2.11"
	merged := hits.MergeAt(at, "ha", []string{"primary", "standby"}, a, b)
	if merged.Judge("r", 30*day) != hits.VerdictUnknown || !slices.Equal(merged.MissingMembers, []string{"standby"}) {
		t.Fatalf("one host counted twice: %+v", merged)
	}
	b.Firewall, b.Host = "primary", "192.0.2.12"
	merged = hits.MergeAt(at, "ha", []string{"primary"}, a, b)
	if merged.Judge("r", 30*day) != hits.VerdictUnknown || len(merged.MissingMembers) != 1 {
		t.Fatal("conflicting member identities accepted")
	}
	b.ExpectedMembers = []string{"standby"}
	if merged = hits.MergeAt(at, "ha", []string{"primary"}, b); len(merged.MissingMembers) != 1 {
		t.Fatal("foreign roster accepted")
	}
}

func TestConflictingMaximaDoNotInventTimes(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	s := hits.Snapshot{Firewall: "f", Taken: now, Since: now.Add(-90 * day), Counters: []hits.Counter{
		{Rule: "a", Hits: 7, FirstHit: now.Add(-3 * day), LastHit: now.Add(-day), Reset: now.Add(-20 * day)},
		{Rule: "a", Hits: 7, FirstHit: now.Add(-3 * day), LastHit: now.Add(-2 * day), Reset: now.Add(-21 * day)},
	}}
	for range 2 {
		for _, x := range []hits.Snapshot{s, hits.MergeAt(now, "f", []string{"f"}, s)} {
			c, ok := x.Counter("a")
			if !ok || c.Hits != 7 || c.FirstHit.IsZero() || !c.LastHit.IsZero() || !c.Reset.IsZero() || x.Window("a") != 0 || x.Judge("a", day) != hits.VerdictUsed {
				t.Errorf("%+v window=%s", c, x.Window("a"))
			}
		}
		slices.Reverse(s.Counters)
	}
}

func BenchmarkIndexTiedEvidence(b *testing.B) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	s := hits.Snapshot{Taken: now, Counters: make([]hits.Counter, 4096)}
	for i := range s.Counters {
		s.Counters[i] = hits.Counter{Rule: "rule", Hits: 7, LastHit: now.Add(-time.Duration(i) * time.Second)}
	}
	b.ReportAllocs()
	for b.Loop() {
		c, ok := s.Indexed().Counter("rule")
		if !ok || c.Hits != 7 || !c.LastHit.IsZero() {
			b.Fatal(c)
		}
	}
}

func TestTiedAliasResetsSurviveEncoding(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	a := hits.Snapshot{Firewall: "a", Taken: now, Since: now.Add(-day), Counters: []hits.Counter{{Rule: "x", Hits: 4, Reset: now.Add(-time.Hour)}}}
	b := a
	b.Counters = []hits.Counter{{Rule: "x", Hits: 4, Reset: now.Add(-2 * time.Hour)}}
	for _, order := range [][]hits.Snapshot{{a, b}, {b, a}} {
		merged := hits.MergeAt(now, "ha", []string{"a"}, order...)
		raw, err := json.Marshal(merged)
		if err != nil {
			t.Fatal(err)
		}
		s, err := hits.Decode(bytes.NewReader(raw), time.Time{}, time.Time{})
		if err != nil || s.Window("x") != 0 || s.Judge("x", day) != hits.VerdictUsed {
			t.Fatal(string(raw), err)
		}
	}
	s := a
	s.Counters = append(slices.Concat(a.Counters, b.Counters), hits.Counter{Rule: "x", Hits: 7, Reset: now.Add(-time.Hour)})
	if s.Window("x") != time.Hour || a.Counters[0].Reset.IsZero() || b.Counters[0].Reset.IsZero() {
		t.Fatal("a lower count invalidated the maximum or modified original evidence")
	}
}
