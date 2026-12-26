package inventory_test

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func TestDiscardStopsDestinationEstimateAndBypassReachesNextHop(t *testing.T) {
	t.Parallel()
	allow := firemon.SecurityRuleSpec{ID: "pass", Action: firemon.ActionPermit}
	for _, action := range []firemon.PolicyRouteAction{firemon.PolicyRouteDiscard, firemon.PolicyRouteBypass} {
		core := firewall(t, []link{{"lan", "users", "10.1.0.1/24"}, {"link", "transit", "10.0.0.2/30"}}, []route{{"0.0.0.0/0", "10.0.0.1"}}, allow).Config()
		core.PolicyRoutes = []firemon.PolicyRoute{{Policy: "gate", ID: "1", Action: action}, {Policy: "gate", ID: "2", Action: firemon.PolicyRouteDiscard}}
		core.PolicyBindings = []firemon.PolicyBinding{{Policy: "gate", Zone: "users"}}
		fw, err := firemon.Compile(core)
		if err != nil {
			t.Fatal(err)
		}
		edge := firewall(t, []link{{"in", "transit", "10.0.0.1/30"}, {"out", "web", "172.16.0.1/24"}}, []route{{"10.1.0.0/24", "10.0.0.2"}}, allow)
		inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: edge}, {Name: "core", Firewall: fw}}, inventory.Options{})
		if err != nil {
			t.Fatal(err)
		}
		for _, named := range []bool{false, true} {
			req := request("10.1.0.8", "172.16.0.5", "tcp/443")
			if named {
				req.Dst = traffic.AddressSet{}
				req.DstDomains = []string{"server.test"}
				req.Resolved = map[string][]netip.Addr{"server.test": {netip.MustParseAddr("172.16.0.5")}}
			}
			tr, err := inv.Locate(req)
			if err != nil {
				t.Fatal(err)
			}
			i := slices.IndexFunc(tr.Crossings, func(c inventory.Crossing) bool { return c.Cluster == "core" })
			if i < 0 || len(tr.UnlocatedDomains) != 0 {
				t.Fatalf("placement: %+v", tr)
			}
			c := tr.Crossings[i]
			if action == firemon.PolicyRouteDiscard {
				if tr.Verdict != query.VerdictDenied || len(tr.Crossings) != 1 || len(c.Crossed) != 0 || len(c.Paths) != 0 || len(c.Dropped) != 1 || len(c.Discarded) != 1 || c.Discarded[0].PolicyRoute != "gate/1" {
					t.Fatalf("discard failed to terminate trace: %+v", tr)
				}
			} else if len(tr.Crossings) != 2 || tr.Verdict != query.VerdictAllowed || len(c.Paths) != 1 || c.Paths[0].BypassPolicyRoute != "gate/1" {
				t.Fatalf("bypass failed to follow route: %+v", tr)
			}
		}
	}
}
