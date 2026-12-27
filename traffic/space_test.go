package traffic_test

import (
	"net/netip"
	"testing"

	"github.com/gatework/firemon/traffic"
)

// Exercise every port, including adjacency, reversed input, and both ends
// of the uint16 range. The reference uses only integer comparisons.
func TestPortSet_ExhaustivePartition(t *testing.T) {
	t.Parallel()
	a := traffic.NewPortSet(traffic.PortRange{Low: 0, High: 1}, traffic.PortRange{Low: 4095, High: 1023}, traffic.PortRange{Low: 65534, High: 65535})
	b := traffic.NewPortSet(traffic.PortRange{Low: 1, High: 512}, traffic.PortRange{Low: 513, High: 1024}, traffic.Port(4095), traffic.Port(65535))
	both, left, either := a.Intersect(b), a.Subtract(b), a.Union(b)
	if !left.Intersect(both).IsEmpty() || !left.Union(both).Equal(a) {
		t.Fatalf("invalid partition: %s, %s", left, both)
	}
	for n := range 1 << 16 {
		p := uint16(n)
		x := n <= 1 || n >= 1023 && n <= 4095 || n >= 65534
		y := n >= 1 && n <= 1024 || n == 4095 || n == 65535
		if both.Contains(p) != (x && y) || left.Contains(p) != (x && !y) || either.Contains(p) != (x || y) {
			t.Fatalf("port %d: intersection=%s difference=%s union=%s", n, both, left, either)
		}
	}
}

// TestSpace_MixedPartition checks each boundary packet independently of
// ServiceSet.ContainsSet, which itself uses subtraction. In particular,
// a union of two rectangles must not fill the corners between them.
func TestSpace_MixedPartition(t *testing.T) {
	t.Parallel()
	bases := []netip.Addr{netip.MustParseAddr("255.255.255.252"), netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffc")}
	var a, b traffic.AddressSet
	var addresses [][4]netip.Addr
	for _, base := range bases {
		row := [4]netip.Addr{base}
		for i := 1; i < len(row); i++ {
			row[i] = row[i-1].Next()
		}
		addresses = append(addresses, row)
		a = a.Union(traffic.AddressRange(row[0], row[2]))
		b = b.Union(traffic.AddressRange(row[1], row[3]))
	}
	services, err := traffic.ParseServiceSet("tcp/65534-65535<-0-1,udp/53<-1-65534,sctp/0-1<-65534-65535,icmp/3,icmpv6/128/0,ip/0-0,47,255")
	if err != nil {
		t.Fatal(err)
	}
	left := traffic.Space{Src: a, Dst: a, Service: traffic.AnyService()}
	right := traffic.Space{Src: b, Dst: b, Service: services}
	var buf [4]traffic.Space
	buf[0] = right
	hit, rest := left.Partition(right, buf[:1])
	if len(rest) != 4 || !rest[0].Equal(right) || !hit.Equal(left.Intersect(right)) {
		t.Fatalf("expected three pieces appended after the sentinel: %v, %v", hit, rest)
	}
	parts := rest[1:]
	for i, part := range parts {
		if part.IsEmpty() || part.Overlaps(right) || !left.ContainsSpace(part) {
			t.Fatalf("invalid remainder %v", part)
		}
		for _, other := range parts[i+1:] {
			if part.Overlaps(other) {
				t.Fatalf("overlapping remainders %v and %v", part, other)
			}
		}
	}
	reassembled := traffic.DisjointRegion(parts...).AppendDisjoint(hit)
	if !reassembled.ContainsSpace(left) || !reassembled.Subtract(left).IsEmpty() {
		t.Fatal("reassembled space differs from the input")
	}

	samples := serviceSamples()
	difference := left.Subtract(right)
	union := traffic.NewRegion(left).Union(traffic.NewRegion(right))
	for _, tc := range []struct {
		name   string
		spaces []traffic.Space
		want   func(x, y bool) bool
	}{
		{"intersection", []traffic.Space{hit}, func(x, y bool) bool { return x && y }},
		{"partition", parts, func(x, y bool) bool { return x && !y }},
		{"difference", difference, func(x, y bool) bool { return x && !y }},
		{"union", union.Spaces(), func(x, y bool) bool { return x || y }},
		{"reassembled", reassembled.Spaces(), func(x, _ bool) bool { return x }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, row := range addresses {
				for i, src := range row {
					for j, dst := range row {
						for _, p := range samples {
							if p.proto == 1 && src.Is6() || p.proto == 58 && src.Is4() {
								continue
							}
							p.src, p.dst = src, dst
							want := tc.want(i <= 2 && j <= 2, i >= 1 && j >= 1 && selectedService(p))
							if n := countMatches(tc.spaces, p); n > 1 || (n == 1) != want {
								t.Fatalf("%+v: %d matches, expected membership %t", p, n, want)
							}
						}
					}
				}
			}
		})
	}
}

func serviceSamples() []point {
	var samples []point
	for _, proto := range []traffic.Protocol{0, 1, 6, 17, 47, 58, 89, 132, 255} {
		for _, sp := range []uint16{0, 1, 2, 65533, 65534, 65535} {
			for _, dp := range []uint16{0, 1, 2, 52, 53, 54, 0x02ff, 0x0300, 0x03ff, 0x0400, 0x7fff, 0x8000, 0x8001, 65533, 65534, 65535} {
				samples = append(samples, point{proto: proto, sport: sp, dpt: dp})
			}
		}
	}
	return samples
}

// selectedService states the service expression in raw wire coordinates.
func selectedService(p point) bool {
	switch p.proto {
	case 0, 47, 255:
		return true
	case 1:
		return p.dpt>>8 == 3
	case 6:
		return p.sport <= 1 && p.dpt >= 65534
	case 17:
		return p.sport >= 1 && p.sport <= 65534 && p.dpt == 53
	case 58:
		return p.dpt == 0x8000
	case 132:
		return p.sport >= 65534 && p.dpt <= 1
	default:
		return false
	}
}

// Count matches in the emitted rectangles so duplicate coverage is observable.
func countMatches(spaces []traffic.Space, p point) int {
	n := 0
	for _, s := range spaces {
		if !s.Src.Contains(p.src) || !s.Dst.Contains(p.dst) {
			continue
		}
		for r := range s.Service.All() {
			if p.proto >= r.ProtocolLow && p.proto <= r.ProtocolHigh && p.sport >= r.Src.Low && p.sport <= r.Src.High && p.dpt >= r.Dst.Low && p.dpt <= r.Dst.High {
				n++
			}
		}
	}
	return n
}
