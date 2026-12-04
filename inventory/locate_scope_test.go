package inventory_test

import (
	"net/netip"
	"testing"

	"github.com/gatework/firemon/inventory"
)

func TestDeclaredOwnerWithoutEgressRemainsOnTrace(t *testing.T) {
	t.Parallel()
	source := firewall(t, []link{{"lan", "users", "10.1.0.1/24"}, {"wan", "transit", "192.0.2.1/30"}}, nil)
	destination := firewall(t, []link{{"up", "outside", "198.51.100.1/30"}, {"server", "servers", "10.2.0.1/24"}}, []route{{"0.0.0.0/0", "198.51.100.2"}})
	inv, err := inventory.New([]inventory.Member{{Name: "source", Firewall: source}, {Name: "destination", Firewall: destination}}, inventory.Options{Protections: []inventory.Protection{{Firewall: "source", Zone: "users", Networks: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")}}, {Firewall: "destination", Zone: "servers", Networks: []netip.Prefix{netip.MustParsePrefix("10.2.0.0/24")}}}})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := inv.Locate(request("10.1.0.8", "10.2.0.8", "tcp/80"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range tr.Crossings {
		if c.Cluster == "source" && c.Unrouted.String() == "10.2.0.8" && len(c.Crossed) == 0 {
			return
		}
	}
	t.Fatalf("a known destination hop masked missing source egress: %d crossings", len(tr.Crossings))
}
