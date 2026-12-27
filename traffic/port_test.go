package traffic_test

import (
	"math"
	"testing"

	"github.com/gatework/firemon/traffic"
)

func TestPortSet_Operations(t *testing.T) {
	t.Parallel()
	var empty traffic.PortSet
	all := traffic.AllPorts()
	web := traffic.NewPortSet(traffic.Port(443), traffic.PortRange{Low: 81, High: 80}, traffic.Port(443))
	if !empty.IsEmpty() || empty.String() != "none" || empty.Ranges() != nil ||
		!all.IsAll() || all.String() != "any" || !all.ContainsSet(web) || web.ContainsSet(all) {
		t.Fatal("empty or full port set mismatch")
	}
	if web.String() != "80-81,443" || !web.ContainsSet(empty) || !web.Union(empty).Equal(web) {
		t.Fatalf("unexpected normalized ports %v", web)
	}
	other := all.Subtract(web)
	if !other.Contains(0) || !other.Contains(math.MaxUint16) || other.Contains(80) ||
		other.Intersect(web).String() != "none" || !other.Union(web).Equal(all) {
		t.Fatalf("bad complement %s", other)
	}
	ranges := web.Ranges()
	ranges[0] = traffic.AnyPort()
	if web.Contains(0) || !web.Contains(443) {
		t.Fatal("mutating the returned ranges changed the set")
	}
}

func TestAnyPortReturnsIndependentValues(t *testing.T) {
	t.Parallel()
	narrowed := traffic.AnyPort()
	narrowed.Low = 1024
	if narrowed.IsAny() || traffic.AnyPort() != (traffic.PortRange{High: math.MaxUint16}) || !traffic.AllPorts().IsAll() {
		t.Fatal("changing a local port range changed the wildcard")
	}
}
