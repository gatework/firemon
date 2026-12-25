package traffic_test

import (
	"encoding/json"
	"errors"
	"net/netip"
	"testing"

	"github.com/gatework/firemon/traffic"
)

func TestAddressSet_WireFormat(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ in, want string }{
		{"none", "none"},
		{"ANY,192.0.2.3", "any"},
		{"::/0,0.0.0.0/0", "any"},
		{"192.0.2.1,,", "192.0.2.1"},
		{"2001:db8::/64,::ffff:192.0.2.7/120", "192.0.2.0/24,2001:db8::/64"},
		{"::ffff:192.0.2.1 - ::ffff:192.0.2.5", "192.0.2.1-192.0.2.5"},
		{"::ffff:192.0.2.1", "192.0.2.1"},
		{"::ffff:192.0.2.1/96", "0.0.0.0/0"},
		{"::ffff:192.0.2.1/95", "::fffe:0:0/95"},
	} {
		t.Run(tt.in, func(t *testing.T) {
			t.Parallel()
			s := traffic.AnyAddress()
			if err := s.UnmarshalText([]byte(tt.in)); err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(s)
			if err != nil || string(encoded) != `"`+tt.want+`"` {
				t.Fatalf("got %s, %v, want %q", encoded, err, tt.want)
			}
			var roundTrip traffic.AddressSet
			if err := json.Unmarshal(encoded, &roundTrip); err != nil || !roundTrip.Equal(s) {
				t.Fatalf("decode %s: %s, %v", encoded, roundTrip, err)
			}
		})
	}
}

func TestAddressSet_Boundaries(t *testing.T) {
	t.Parallel()
	mapped := netip.MustParseAddr("::ffff:192.0.2.1")
	s := traffic.NewAddressSet(netip.Prefix{}, netip.PrefixFrom(mapped, 128))
	if v, ok := s.Single(); !ok || v != mapped.Unmap() || !s.Contains(mapped) {
		t.Fatalf("mapped singleton %s, %v, %v", s, v, ok)
	}
	if !traffic.AnyIPv4().Contains(mapped) || traffic.AnyIPv6().Contains(mapped) {
		t.Fatal("mapped address must match IPv4 only")
	}
	if !traffic.AddressRange(mapped, mapped.Unmap()).Equal(s) {
		t.Fatal("typed endpoints must be compared after unmapping")
	}
	if !traffic.AddressRange(mapped, netip.MustParseAddr("::1")).IsEmpty() {
		t.Fatal("different address families formed a range")
	}
	if !traffic.AddressRange(mapped.Next(), mapped).IsEmpty() {
		t.Fatal("descending endpoints formed a range")
	}
	var empty traffic.AddressSet
	if s.Relation(empty) != traffic.RelationSuperset || empty.Relation(s) != traffic.RelationSubset ||
		empty.Relation(empty) != traffic.RelationEqual || s.Overlaps(empty) {
		t.Fatal("inclusion of the empty set changed")
	}
	if !traffic.UnionAll(s, empty, traffic.AnyIPv6()).SharesFamily(traffic.AnyIPv6()) ||
		s.SharesFamily(traffic.AnyIPv6()) || empty.SharesFamily(traffic.AnyAddress()) {
		t.Fatal("address family mismatch")
	}
	if _, ok := traffic.AnyAddress().Single(); ok {
		t.Fatal("any must not be a single address")
	}
	if _, ok := empty.Single(); ok {
		t.Fatal("empty must not be a single address")
	}
}

func TestAddressSet_FailedDecodePreservesValue(t *testing.T) {
	t.Parallel()
	before := traffic.AnyIPv6()
	for _, text := range []string{"", " , , ", "any,invalid", "none,192.0.2.1", "192.0.2.1-::ffff:192.0.2.5"} {
		dst := before
		if err := dst.UnmarshalText([]byte(text)); !errors.Is(err, traffic.ErrInvalidAddress) || !dst.Equal(before) {
			t.Errorf("decode %q left %s, error %v", text, dst, err)
		}
	}
}

func TestAddressSet_InvalidScopeAndMappedBoundaries(t *testing.T) {
	t.Parallel()
	for _, text := range []string{
		"fe80::1%en0",
		"fe80::1%en0-fe80::2",
		"fe80::1-fe80::2%en0",
		"::ffff:192.0.2.1%en0",
		"::fffe:ffff:ffff-::ffff:192.0.2.1",
		"any,::ffff:192.0.2.1-2001:db8::1",
	} {
		if got, err := traffic.ParseAddressSet(text); !errors.Is(err, traffic.ErrInvalidAddress) || !got.IsEmpty() {
			t.Errorf("ParseAddressSet(%q) = %s, %v", text, got, err)
		}
	}
	for _, text := range []string{"fe80::1%en0", "::ffff:192.0.2.1%en0"} {
		a := netip.MustParseAddr(text)
		if traffic.AnyAddress().Contains(a) || !traffic.AddressRange(a, a).IsEmpty() {
			t.Errorf("accepted scoped address %s", a)
		}
	}
}

// A calculation can expose IPv6 addresses in ::ffff:0:0/96 even though
// the same literal entered by the operator denotes IPv4.
func TestAddressSet_RejectsAmbiguousMappedEncoding(t *testing.T) {
	t.Parallel()
	prefix := func(text string) traffic.AddressSet {
		return traffic.NewAddressSet(netip.MustParsePrefix(text))
	}
	wide := prefix("::fffe:0:0/95")
	if encoded, err := wide.MarshalText(); err != nil || string(encoded) != "::fffe:0:0/95" {
		t.Fatalf("valid containing IPv6 prefix: %q, %v", encoded, err)
	}
	residual := wide.Subtract(prefix("::fffe:0:0/96"))
	if residual.IsEmpty() || residual.Overlaps(traffic.AnyIPv4()) || !traffic.AnyIPv6().ContainsSet(residual) {
		t.Fatal("the residual must remain IPv6")
	}
	for _, s := range []traffic.AddressSet{
		residual,
		wide.Union(prefix("::fffd:ffff:ffff/128")),
		residual.Union(traffic.AnyIPv4()),
	} {
		if text, err := s.MarshalText(); !errors.Is(err, traffic.ErrInvalidAddress) || len(text) != 0 {
			t.Errorf("MarshalText(%s) = %q, %v", s, text, err)
		}
		if _, err := json.Marshal(s); !errors.Is(err, traffic.ErrInvalidAddress) {
			t.Errorf("JSON encoded ambiguous set %s: %v", s, err)
		}
	}
}
