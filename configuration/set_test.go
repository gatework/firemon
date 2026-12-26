package configuration

import (
	"net/netip"
	"testing"
)

// Test both forms directly: an archive will normally reject duplicate hosts
// before binding evidence, but an index must still agree with a linear scan.
func TestSnapshotSet_MemberByHost(t *testing.T) {
	t.Parallel()
	v4 := netip.MustParseAddr("192.0.2.1")
	v6 := netip.MustParseAddr("2001:db8::1")
	mapped := netip.MustParseAddr("::ffff:192.0.2.1")
	for _, tc := range []struct {
		name  string
		query netip.Addr
		want  string
	}{
		{"first entry wins", v4, "first"},
		{"mapped query", mapped, "first"},
		{"native IPv6", v6, "v6"},
		{"not present", netip.MustParseAddr("192.0.2.2"), ""},
		{"invalid query", netip.Addr{}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			var s SnapshotSet
			for i, ip := range []netip.Addr{mapped, v4, v4, v6} {
				var m Member
				m.Device.Mgmt = ip
				m.Device.ID = []string{"mapped-record", "first", "duplicate", "v6"}[i]
				s.Members = append(s.Members, m)
			}
			for _, bound := range []bool{false, true} {
				if bound {
					s.bindEvidence()
				}
				got, ok := s.MemberByHost(tc.query)
				if ok != (tc.want != "") || got.Device.ID != tc.want {
					t.Fatalf("bound=%t: got (%q, %t), want %q", bound, got.Device.ID, ok, tc.want)
				}
			}
		})
	}
}

// A caller that violates the archive's read-only contract must never
// receive a different management address through a stale position.
func TestSnapshotSet_MemberByHostStalePosition(t *testing.T) {
	t.Parallel()
	a := netip.MustParseAddr("192.0.2.1")
	b := netip.MustParseAddr("192.0.2.2")
	s := SnapshotSet{Members: make([]Member, 2)}
	s.Members[0].Device.Mgmt, s.Members[1].Device.Mgmt = a, b
	s.bindEvidence()
	s.Members[0], s.Members[1] = s.Members[1], s.Members[0]
	if _, ok := s.MemberByHost(a); ok {
		t.Fatal("accepted a re-ordered member through the stale index")
	}
	s.Members = s.Members[:1]
	if _, ok := s.MemberByHost(b); ok {
		t.Fatal("accepted an out-of-range member position")
	}
}
