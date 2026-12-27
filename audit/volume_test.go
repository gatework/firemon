package audit

import (
	"math"
	"testing"

	"github.com/gatework/firemon/traffic"
)

func TestVolumeDualStack(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		prefix string
		bits   int
	}{
		{"::/0", 128}, {"2001:db8::/48", 80}, {"2001:db8:1::/64", 64}, {"192.0.2.0/24", 8},
	} {
		addresses, err := traffic.ParseAddressSet(tc.prefix)
		if err != nil {
			t.Fatal(err)
		}
		s := traffic.Space{Src: addresses, Dst: addresses, Service: traffic.NewService(traffic.ProtocolTCP, traffic.PortRange{Low: 1, High: 2}, traffic.Port(443))}
		if got, want := volume(s), math.Ldexp(2, 2*tc.bits); got != want {
			t.Errorf("%s: got %g want %g", tc.prefix, got, want)
		}
	}
}
