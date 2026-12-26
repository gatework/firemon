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

func TestDiscardKeepsExplicitApplicationMember(t *testing.T) {
	t.Parallel()
	cfg := firewall(t, []link{{"lan", "users", "10.1.0.1/24"}, {"link", "transit", "10.0.0.2/30"}}, []route{{"0.0.0.0/0", "10.0.0.1"}}, firemon.SecurityRuleSpec{ID: "permit", Action: firemon.ActionPermit}).Config()
	cfg.Applications = firemon.ServiceBook{"ssl": {firemon.PortEntry(6, traffic.Port(443))}, "api": {firemon.PortEntry(6, traffic.Port(443))}}
	cfg.ApplicationGroups = map[string][]string{"secure": {"ssl", "api"}}
	cfg.PolicyRoutes = []firemon.PolicyRoute{{Policy: "gate", ID: "1", Action: firemon.PolicyRouteDiscard, Conditions: []firemon.Condition{firemon.ApplicationCondition("api")}}}
	cfg.PolicyBindings = []firemon.PolicyBinding{{Policy: "gate", Zone: "users"}}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: fw}}, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	q := request("10.1.0.4", "172.16.0.5", "tcp/443")
	q.Applications = []string{"secure"}
	tr, err := inv.Locate(q)
	if err != nil || len(tr.Crossings) != 1 {
		t.Fatalf("fixture %v, %v", tr.Verdict, err)
	}
	c := tr.Crossings[0]
	if len(c.Paths) != 1 || len(c.Discarded) != 1 || len(c.Dropped) != 1 || tr.Verdict != query.VerdictPartial {
		t.Fatalf("paths %d discarded %d confirmed drops %d verdict %s", len(c.Paths), len(c.Discarded), len(c.Dropped), tr.Verdict)
	}
}

func TestOnlyForwardedGroupMembersReachNextHop(t *testing.T) {
	t.Parallel()
	allow := firemon.SecurityRuleSpec{ID: "pass", Action: firemon.ActionPermit}
	core := firewall(t, []link{{"lan", "users", "10.1.0.1/24"}, {"link", "transit", "10.0.0.2/30"}}, []route{{"0.0.0.0/0", "10.0.0.1"}}, allow).Config()
	core.Applications = firemon.ServiceBook{"ssl": {firemon.PortEntry(6, traffic.Port(443))}, "api": {firemon.PortEntry(6, traffic.Port(443))}}
	core.ApplicationGroups = map[string][]string{"secure": {"ssl", "api"}}
	core.PolicyRoutes = []firemon.PolicyRoute{{Policy: "gate", ID: "1", Action: firemon.PolicyRouteDiscard, Conditions: []firemon.Condition{firemon.ApplicationCondition("api")}}}
	core.PolicyBindings = []firemon.PolicyBinding{{Policy: "gate", Zone: "users"}}
	fw, err := firemon.Compile(core)
	if err != nil {
		t.Fatal(err)
	}
	edge := firewall(t, []link{{"in", "transit", "10.0.0.1/30"}, {"out", "web", "172.16.0.1/24"}}, []route{{"10.1.0.0/24", "10.0.0.2"}}, allow).Config()
	edge.Applications = core.Applications
	edge.ApplicationGroups = core.ApplicationGroups
	edge.Rules[0].Conditions = []firemon.Condition{firemon.ApplicationCondition("api")}
	next, err := firemon.Compile(edge)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.New([]inventory.Member{{Name: "core", Firewall: fw}, {Name: "edge", Firewall: next}}, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	q := request("10.1.0.4", "172.16.0.5", "tcp/443")
	q.Applications = []string{"secure"}
	tr, err := inv.Locate(q)
	if err != nil || len(tr.Crossings) != 2 {
		t.Fatalf("fixture %v, %v", tr.Verdict, err)
	}
	i := slices.IndexFunc(tr.Crossings, func(c inventory.Crossing) bool { return c.Cluster == "edge" })
	paths := tr.Crossings[i].Paths
	if tr.Verdict != query.VerdictDenied || len(paths) != 1 || !slices.Equal(paths[0].AppFamily, []string{"ssl"}) || paths[0].Application != "secure" {
		t.Fatalf("one blocked upstream and the other downstream, paths %d verdict %s", len(paths), tr.Verdict)
	}
}

func TestForwardedApplicationCannotBecomeGroup(t *testing.T) {
	t.Parallel()
	allow := firemon.SecurityRuleSpec{ID: "pass", Action: firemon.ActionPermit}
	core := firewall(t, []link{{"lan", "users", "10.1.0.1/24"}, {"link", "transit", "10.0.0.2/30"}}, []route{{"0.0.0.0/0", "10.0.0.1"}}, allow).Config()
	core.Applications = firemon.ServiceBook{"ssl": {firemon.PortEntry(6, traffic.Port(443))}}
	fw, err := firemon.Compile(core)
	if err != nil {
		t.Fatal(err)
	}
	edge := firewall(t, []link{{"in", "transit", "10.0.0.1/30"}, {"out", "web", "172.16.0.1/24"}}, []route{{"10.1.0.0/24", "10.0.0.2"}}, allow).Config()
	edge.Applications = firemon.ServiceBook{"api": {firemon.PortEntry(6, traffic.Port(443))}}
	edge.ApplicationGroups = map[string][]string{"ssl": {"api"}}
	edge.Rules[0].Conditions = []firemon.Condition{firemon.ApplicationCondition("api")}
	next, err := firemon.Compile(edge)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.New([]inventory.Member{{Name: "core", Firewall: fw}, {Name: "edge", Firewall: next}}, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	q := request("10.1.0.4", "172.16.0.5", "tcp/443")
	q.Applications = []string{"ssl"}
	tr, err := inv.Locate(q)
	if err != nil || tr.Verdict != query.VerdictIndeterminate {
		t.Fatalf("receiving hop reinterpreted ssl as api: %s, %v", tr.Verdict, err)
	}
}
