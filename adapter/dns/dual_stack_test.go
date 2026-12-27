package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestDualStackLookup(t *testing.T) {
	t.Parallel()
	v4 := netip.MustParseAddr("192.0.2.5")
	v6 := netip.MustParseAddr("2001:db8::5")
	for _, tc := range []struct {
		name string
		v6   []netip.Addr
		err  error
		want int
	}{
		{"both", []netip.Addr{v6}, nil, 2},
		{"v4 only", nil, &net.DNSError{IsNotFound: true}, 1},
		{"incomplete", nil, &net.DNSError{IsTemporary: true}, 0},
		{"timeout", nil, &net.DNSError{IsTimeout: true}, 0},
		{"invalid family", []netip.Addr{v4}, nil, 0},
		{"empty", nil, nil, 0},
		{"partial", []netip.Addr{v6}, errors.New("incomplete"), 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			lookup := func(_ context.Context, network, _ string) ([]netip.Addr, error) {
				if network == "ip4" {
					return []netip.Addr{v4}, nil
				}
				if network != "ip6" {
					t.Fatalf("unexpected family %s", network)
				}
				return tc.v6, tc.err
			}
			got, err := lookupBoth(t.Context(), lookup, "api.test")
			if len(got) != tc.want || (err != nil) != (tc.want == 0) {
				t.Fatalf("got %v, %v", got, err)
			}
		})
	}
}
