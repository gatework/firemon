package configuration

import (
	"fmt"
	"net/netip"
	"testing"
)

// Include the one-time work of binding a set and one complete pass over
// its members, as when applying selectors to a pinned snapshot.
func BenchmarkSnapshotSet_MemberByHost(b *testing.B) {
	for _, size := range []int{100, 1000} {
		b.Run(fmt.Sprintf("members=%d", size), func(b *testing.B) {
			hosts := make([]netip.Addr, size)
			s := SnapshotSet{Members: make([]Member, size)}
			for i := range hosts {
				hosts[i] = netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})
				s.Members[i].Device.Mgmt = hosts[i]
			}
			b.ReportAllocs()
			for b.Loop() {
				s.bindEvidence()
				for _, host := range hosts {
					m, ok := s.MemberByHost(host)
					if !ok || m.Device.Mgmt != host {
						b.Fatal("incorrect member")
					}
				}
			}
		})
	}
}
