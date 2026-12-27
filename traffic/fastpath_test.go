package traffic

import (
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	"go4.org/netipx"

	"github.com/gatework/netops/v2/set/ipset"
)

// netipx stays in tests as an independent oracle for both families.
func ipSet(t *testing.T, s AddressSet) *netipx.IPSet {
	t.Helper()
	var b netipx.IPSetBuilder
	for _, r := range s.Ranges() {
		b.AddRange(netipx.IPRangeFrom(r.From(), r.To()))
	}
	return referenceSet(t, &b)
}

func referenceSet(t *testing.T, b *netipx.IPSetBuilder) *netipx.IPSet {
	t.Helper()
	s, err := b.IPSet()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func reference(t *testing.T, a, b *netipx.IPSet, op func(*netipx.IPSetBuilder, *netipx.IPSet)) *netipx.IPSet {
	t.Helper()
	var bld netipx.IPSetBuilder
	bld.AddSet(a)
	op(&bld, b)
	return referenceSet(t, &bld)
}

// Compare the ranges themselves, without re-normalizing the expected set
// through the implementation under test.
func requireAddressSet(t *testing.T, name string, got AddressSet, want *netipx.IPSet) {
	t.Helper()
	if !slices.EqualFunc(got.Ranges(), want.Ranges(), func(a ipset.Range, b netipx.IPRange) bool {
		return a.From() == b.From() && a.To() == b.To()
	}) {
		t.Fatalf("%s = %s, want %v", name, got, want.Ranges())
	}
}

func TestSetOps_FastPathsAgree(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(1, 2))
	random := func() (AddressSet, *netipx.IPSet) {
		var actual ipset.Builder
		var b netipx.IPSetBuilder
		for range rng.IntN(4) {
			// Mostly a dense IPv4 neighbourhood; sometimes the ends of the
			// IPv4 space, or IPv6, so both families and the edges mix.
			var from netip.Addr
			switch rng.IntN(6) {
			case 0:
				from = netip.AddrFrom4([4]byte{0, 0, 0, byte(rng.IntN(3))})
			case 1:
				from = netip.AddrFrom4([4]byte{255, 255, 255, byte(250 + rng.IntN(6))})
			case 2:
				from = netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: byte(rng.IntN(256))})
			default:
				from = netip.AddrFrom4([4]byte{10, 0, byte(rng.IntN(4)), byte(rng.IntN(256))})
			}
			to := from
			for range rng.IntN(300) {
				if next := to.Next(); next.IsValid() && next.BitLen() == from.BitLen() {
					to = next
				}
			}
			b.AddRange(netipx.IPRangeFrom(from, to))
			actual.AddRange(from, to)
		}
		return buildValid(&actual), referenceSet(t, &b)
	}
	for range 20000 {
		a, left := random()
		b, right := random()
		requireAddressSet(t, "build", a, left)
		requireAddressSet(t, "union", a.Union(b), reference(t, left, right, (*netipx.IPSetBuilder).AddSet))
		requireAddressSet(t, "union all", UnionAll(a, b, a), reference(t, left, right, (*netipx.IPSetBuilder).AddSet))
		requireAddressSet(t, "intersection", a.Intersect(b), reference(t, left, right, (*netipx.IPSetBuilder).Intersect))
		requireAddressSet(t, "difference", a.Subtract(b), reference(t, left, right, (*netipx.IPSetBuilder).RemoveSet))
		if !slices.Equal(a.Prefixes(), left.Prefixes()) {
			t.Fatalf("prefixes of %s = %v, want %v", a, a.Prefixes(), left.Prefixes())
		}
		if a.Overlaps(b) != left.Overlaps(right) {
			t.Fatalf("%s overlaps %s", a, b)
		}
		probe := netip.AddrFrom4([4]byte{10, 0, byte(rng.IntN(4)), byte(rng.IntN(256))})
		if a.Contains(probe) != left.Contains(probe) {
			t.Fatalf("%s contains %s", a, probe)
		}
		uncovered := reference(t, right, left, (*netipx.IPSetBuilder).RemoveSet)
		if got, want := a.ContainsSet(b), len(uncovered.Ranges()) == 0; got != want {
			t.Fatalf("%s ⊇ %s = %v, want %v", a, b, got, want)
		}
	}
}

// TestRegion_UnionAgreesWithAdd: Union and NewRegion, built in one slice,
// hold the same packets as adding spaces one by one, and stay disjoint.
func TestRegion_UnionAgreesWithAdd(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(3, 4))
	space := func() Space {
		lo := byte(rng.IntN(200))
		src := AddressRange(netip.AddrFrom4([4]byte{10, 0, 0, lo}), netip.AddrFrom4([4]byte{10, 0, 0, lo + byte(rng.IntN(50))}))
		dst := AddressRange(netip.AddrFrom4([4]byte{10, 1, 0, lo}), netip.AddrFrom4([4]byte{10, 1, 0, lo + byte(rng.IntN(50))}))
		port := uint16(rng.IntN(100))
		return Space{Src: src, Dst: dst, Service: PortService(ProtocolTCP, PortRange{Low: port, High: port + uint16(rng.IntN(20))})}
	}
	for range 500 {
		var spaces []Space
		for range rng.IntN(8) {
			spaces = append(spaces, space())
		}
		var added Region
		for _, s := range spaces {
			added = added.Add(s)
		}
		half := len(spaces) / 2
		for _, got := range []Region{NewRegion(spaces...), NewRegion(spaces[:half]...).Union(NewRegion(spaces[half:]...))} {
			if !got.SubtractRegion(added).IsEmpty() || !added.SubtractRegion(got).IsEmpty() {
				t.Fatalf("union %s, added %s", got, added)
			}
			for i, a := range got.spaces {
				for _, b := range got.spaces[i+1:] {
					if a.Overlaps(b) {
						t.Fatalf("spaces overlap: %s and %s", a, b)
					}
				}
			}
		}
	}
}
