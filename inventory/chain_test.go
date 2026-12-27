package inventory_test

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// natLab: the edge publishes 203.0.113.10:443 as 10.2.0.9:8443, a server
// behind core. Core only sees the translated packet.
func natLab(t *testing.T, coreRules ...firemon.SecurityRuleSpec) *inventory.Inventory {
	t.Helper()
	core := firewall(t,
		[]link{{"c0", "transit", "10.0.0.2/30"}, {"c1", "users", "10.1.0.1/16"}, {"c2", "servers", "10.2.0.1/16"}},
		[]route{{"0.0.0.0/0", "10.0.0.1"}}, coreRules...)
	cfg := edgeConfig()
	cfg.NATRules = []firemon.NATRuleSpec{{
		ID: "pub", From: []string{"internet"}, Destination: []firemon.AddressRef{firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr("203.0.113.10")))},
		Services: []string{"any"},
		TranslatedDestination: firemon.Translation{Mode: firemon.TranslationModeAddress,
			Addresses: []firemon.AddressRef{firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr("10.2.0.9")))}, Port: 8443},
	}}
	cfg.Rules = []firemon.SecurityRuleSpec{{ID: "in", From: []string{"internet"}, To: []string{"inside"}, Action: firemon.ActionPermit}}
	edge, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.New([]inventory.Member{{Name: "core", Firewall: core}, {Name: "edge", Firewall: edge}}, inventory.Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	return inv
}

func edgeConfig() *firemon.Config {
	return &firemon.Config{
		Vendor:         firemon.VendorPaloAlto,
		Semantics:      firemon.Semantics{InterzoneAction: firemon.ActionDeny, IntrazoneAction: firemon.ActionPermit, DefaultVirtualRouter: "vr", PolicyDestination: firemon.AddressStageOriginal},
		VirtualRouters: []firemon.VirtualRouter{{Name: "vr"}},
		Zones:          []firemon.Zone{{Name: "internet"}, {Name: "inside"}},
		Interfaces: []firemon.Interface{
			{Name: "e0", Zone: "internet", VirtualRouter: "vr", Addresses: []netip.Prefix{netip.MustParsePrefix("203.0.113.2/28")}},
			{Name: "e1", Zone: "inside", VirtualRouter: "vr", Addresses: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/30")}},
		},
		Routes: []firemon.Route{
			{VirtualRouter: "vr", Destination: netip.MustParsePrefix("0.0.0.0/0"), NextHop: netip.MustParseAddr("203.0.113.1")},
			{VirtualRouter: "vr", Destination: netip.MustParsePrefix("10.0.0.0/8"), NextHop: netip.MustParseAddr("10.0.0.2")},
		},
		Services: []firemon.Service{{Name: "any", Predefined: true, Entries: []firemon.ServiceEntry{{AnyProtocol: true}}}},
	}
}

func TestFleetNATFollowsTheArrivingSourceToTheNextHop(t *testing.T) {
	t.Parallel()
	allow := firemon.SecurityRuleSpec{ID: "pass", Action: firemon.ActionPermit}
	core := firewall(t, []link{{"uplink", "transit", "10.0.0.2/30"}, {"lan", "users", "10.1.0.1/24"}},
		[]route{{"0.0.0.0/0", "10.0.0.1"}}, allow).Config()
	core.Semantics.NATOrder = firemon.NATOrderSingle
	edge := edgeConfig()
	edge.Rules = []firemon.SecurityRuleSpec{allow}
	host := func(ip string) []firemon.AddressRef {
		return []firemon.AddressRef{firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr(ip)))}
	}
	core.NATRules = []firemon.NATRuleSpec{{ID: "translate-seven", Source: host("10.1.0.7"),
		TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: host("10.0.0.2")}}}
	edge.NATRules = []firemon.NATRuleSpec{{ID: "public", From: []string{"inside"}, To: []string{"internet"},
		TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: host("203.0.113.2")}}}
	var members []inventory.Member
	for _, x := range []struct {
		name string
		cfg  *firemon.Config
	}{{"core", core}, {"edge", edge}} {
		fw, err := firemon.Compile(x.cfg)
		if err != nil {
			t.Fatal(err)
		}
		members = append(members, inventory.Member{Name: x.name, Firewall: fw})
	}
	inv, err := inventory.New(members, inventory.Options{Protections: []inventory.Protection{
		{Firewall: "core", Zone: "users", Networks: []netip.Prefix{netip.MustParsePrefix("10.1.0.0/24")}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ ip, rule string }{{"10.1.0.5", "public"}, {"10.1.0.7", "translate-seven"}} {
		addr, _ := traffic.ParseAddressSet(tc.ip)
		for _, dst := range []string{"", "192.0.2.9"} {
			req := query.Request{}
			if dst != "" {
				req.Dst, _ = traffic.ParseAddressSet(dst)
			}
			result, err := inv.LookupNAT(t.Context(), inventory.NATQuery{Address: addr, Destination: req.Dst})
			if err != nil {
				t.Fatal(err)
			}
			hits := map[string]bool{}
			for _, r := range result.Mappings {
				for _, u := range r.Entries {
					if len(u.FirstMatches) > 0 {
						hits[u.RuleID] = true
					}
				}
			}
			if len(hits) != 1 || !hits[tc.rule] {
				t.Errorf("source %s destination %q: %v, want %s", tc.ip, dst, hits, tc.rule)
			}
		}
	}
}

func TestFleetNATDistinguishesRouteTiesAndTenantRoutes(t *testing.T) {
	t.Parallel()
	fw := edgeConfig()
	fw.NATRules = []firemon.NATRuleSpec{{ID: "egress", From: []string{"inside"}, To: []string{"internet"},
		TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeInterface, Interface: "e0"}}}
	fw.VirtualRouters = append(fw.VirtualRouters, firemon.VirtualRouter{Name: "empty"})
	fw.Semantics.DefaultVirtualRouter = "empty"
	model, err := firemon.Compile(fw)
	if err != nil {
		t.Fatal(err)
	}
	remote := firewall(t, []link{{"remote", "remote", "172.16.20.1/24"}}, nil)
	addr, _ := traffic.ParseAddressSet("10.0.0.2")
	for _, tc := range []struct {
		second    *firemon.Firewall
		confirmed bool
	}{{remote, true}, {model, false}} {
		inv, err := inventory.New([]inventory.Member{{Name: "first", Firewall: model}, {Name: "second", Firewall: tc.second}}, inventory.Options{})
		if err != nil {
			t.Fatal(err)
		}
		result, err := inv.LookupNAT(t.Context(), inventory.NATQuery{Address: addr, IncludeRules: true})
		if err != nil {
			t.Fatal(err)
		}
		seen := false
		for _, row := range result.RuleEvidence {
			for _, u := range row.Entries {
				seen = true
				if u.VirtualRouter != "vr" || u.ConfirmedMatch != tc.confirmed ||
					!tc.confirmed && (u.State != query.NATStatePossible || len(u.FirstMatches) != 0) {
					t.Fatalf("confirmed=%t: %+v", tc.confirmed, u)
				}
			}
		}
		if !seen {
			t.Fatalf("non-default router was skipped, confirmed=%t", tc.confirmed)
		}
	}
}

func TestLocate_HandsTranslatedTrafficOn(t *testing.T) {
	t.Parallel()
	toServer := firemon.SecurityRuleSpec{ID: "srv", From: []string{"transit"}, To: []string{"servers"}, Action: firemon.ActionPermit,
		Destination:    []firemon.AddressRef{firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr("10.2.0.9")))},
		ServiceEntries: []firemon.ServiceEntry{firemon.PortEntry(6, portRange(8443))}}
	for _, tt := range []struct {
		name  string
		rules []firemon.SecurityRuleSpec
		want  query.Verdict
	}{
		{"core permits the translated server port", []firemon.SecurityRuleSpec{toServer}, query.VerdictAllowed},
		{"core denies it by default", nil, query.VerdictDenied},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			tr, err := natLab(t, tt.rules...).Locate(request("198.51.100.5", "203.0.113.10", "tcp/443"))
			if err != nil {
				t.Fatal(err)
			}
			var core *inventory.Crossing
			for i := range tr.Crossings {
				if tr.Crossings[i].Cluster == "core" {
					core = &tr.Crossings[i]
				}
			}
			if core == nil {
				t.Fatalf("core not reached through NAT: %v", names(tr))
			}
			if len(core.Upstream) != 1 || core.Upstream[0].Cluster != "edge" {
				t.Fatalf("upstream %+v", core.Upstream)
			}
			p := core.Paths[0]
			if p.Original.Dst.String() != "10.2.0.9" || p.Original.Service.String() != "tcp/8443" || p.From != "transit" || p.To != "servers" {
				t.Fatalf("core evaluated %s %s->%s", p.Original, p.From, p.To)
			}
			if core.Seq <= seqOf(tr, "edge") {
				t.Fatalf("core seq %d after edge %d", core.Seq, seqOf(tr, "edge"))
			}
			if tr.Verdict != tt.want {
				t.Fatalf("verdict %s, want %s", tr.Verdict, tt.want)
			}
		})
	}
}

// Without NAT the chain changes nothing but the order.
func TestLocate_ChainKeepsUntranslatedTraffic(t *testing.T) {
	t.Parallel()
	webOut := firemon.SecurityRuleSpec{ID: "web", From: []string{"users"}, To: []string{"transit"}, Action: firemon.ActionPermit}
	tr, err := lab(t, webOut).Locate(request("10.1.0.5", "203.0.113.208", "tcp/443"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range tr.Crossings {
		if len(c.Upstream) != 0 {
			t.Fatalf("%s has upstream %+v", c.Cluster, c.Upstream)
		}
	}
	if seqOf(tr, "core") >= seqOf(tr, "edge") {
		t.Fatalf("core %d must come before edge %d", seqOf(tr, "core"), seqOf(tr, "edge"))
	}
}

func seqOf(tr inventory.Trace, cluster string) int {
	for _, c := range tr.Crossings {
		if c.Cluster == cluster {
			return c.Seq
		}
	}
	return -1
}

func portRange(p uint16) traffic.PortRange { return traffic.Port(p) }

// The firewall behind the NAT is planned for the server it really sees.
func TestPlan_DesignsTranslatedTraffic(t *testing.T) {
	t.Parallel()
	inv := natLab(t)
	r := request("198.51.100.5", "203.0.113.10", "tcp/443")
	plans, err := inv.Plan(design.Intent{Src: r.Src, Dst: r.Dst, Service: r.Service, Name: "T1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, cp := range plans {
		if cp.Cluster != "core" {
			continue
		}
		if !cp.Plan.Verified {
			t.Fatalf("core plan not verified: %s", cp.Plan.VerifyError)
		}
		for _, c := range cp.Plan.Changes {
			if a, ok := c.(design.AddRule); ok {
				got := a.Rule.Destination[0].String() + " " + a.Rule.Services[0]
				if !strings.Contains(got, "10.2.0.9") || !strings.Contains(got, "8443") {
					t.Fatalf("core rule for %s", got)
				}
				return
			}
		}
		t.Fatalf("no rule on core: %v", cp.Plan.Changes)
	}
	t.Fatal("core not planned")
}

func TestLocate_NATRetainsUntranslatedService(t *testing.T) {
	t.Parallel()
	cfg := edgeConfig()
	cfg.Services = append(cfg.Services, firemon.Service{Name: "https", Entries: []firemon.ServiceEntry{firemon.PortEntry(6, traffic.Port(443))}})
	cfg.NATRules = []firemon.NATRuleSpec{{ID: "publish", From: []string{"internet"}, Services: []string{"https"},
		Destination: []firemon.AddressRef{firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr("10.2.0.20")))},
		TranslatedDestination: firemon.Translation{Mode: firemon.TranslationModeAddress, Port: 8443,
			Addresses: []firemon.AddressRef{firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr("10.2.0.9")))}}}}
	cfg.Rules = []firemon.SecurityRuleSpec{{ID: "public", Action: firemon.ActionPermit}}
	edge, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	core := firewall(t, []link{{"c0", "transit", "10.0.0.2/30"}, {"c1", "servers", "10.2.0.1/16"}},
		[]route{{"0.0.0.0/0", "10.0.0.1"}},
		firemon.SecurityRuleSpec{ID: "web", Action: firemon.ActionPermit, ServiceEntries: []firemon.ServiceEntry{firemon.PortEntry(6, traffic.Port(8443))}})
	inv, err := inventory.New([]inventory.Member{{Name: "core", Firewall: core}, {Name: "edge", Firewall: edge}}, inventory.Options{
		Protections: []inventory.Protection{{Firewall: "edge", Zone: "internet", Networks: []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := request("198.51.100.5", "10.2.0.20", "tcp/80,tcp/443")
	tr, err := inv.Locate(req)
	if err != nil {
		t.Fatal(err)
	}
	var seen traffic.Region
	for _, c := range tr.Crossings {
		if c.Cluster == "core" {
			for _, p := range c.Paths {
				seen = seen.Add(p.Original)
			}
		}
	}
	plain := request("198.51.100.5", "10.2.0.20", "tcp/80")
	rewritten := request("198.51.100.5", "10.2.0.9", "tcp/8443")
	want := traffic.NewRegion(plain.Space(), rewritten.Space())
	if !seen.SubtractRegion(want).IsEmpty() || !want.SubtractRegion(seen).IsEmpty() {
		t.Fatalf("core receives %s, want %s", seen, want)
	}
	flows := access.Flows(tr, nil, []traffic.AddressSet{req.Src}, []traffic.AddressSet{req.Dst}, req.Service)
	if len(flows) != 1 || flows[0].Status != access.FlowNeedChange {
		t.Fatalf("downstream denial of the untranslated service lost: %+v", flows)
	}
}

// Two gateways on one interface carry different members of a DNAT pool.
func TestLocate_NATPartitionsTranslatedDestinationsByGateway(t *testing.T) {
	t.Parallel()
	cfg := edgeConfig()
	cfg.Interfaces[1].Addresses = []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}
	host := func(s string) firemon.AddressRef {
		return firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr(s)))
	}
	cfg.NATRules = []firemon.NATRuleSpec{{
		ID: "pool", From: []string{"internet"}, Destination: []firemon.AddressRef{host("203.0.113.10")}, Services: []string{"any"},
		TranslatedDestination: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{host("10.2.0.9"), host("10.3.0.9")}, Port: 8443},
	}}
	var members []inventory.Member
	want := map[string]string{"east": "10.2.0.9", "west": "10.3.0.9"}
	for _, peer := range []struct{ name, gateway, prefix, iface string }{
		{"east", "10.0.0.2", "10.2.0.0/24", "10.2.0.1/24"}, {"west", "10.0.0.3", "10.3.0.0/24", "10.3.0.1/24"},
	} {
		cfg.Routes = append(cfg.Routes, firemon.Route{VirtualRouter: "vr", Destination: netip.MustParsePrefix(peer.prefix), NextHop: netip.MustParseAddr(peer.gateway)})
		fw := firewall(t, []link{{"uplink", "outside", peer.gateway + "/24"}, {"lan", "servers", peer.iface}}, []route{{"0.0.0.0/0", "10.0.0.1"}})
		members = append(members, inventory.Member{Name: peer.name, Firewall: fw})
	}
	edge, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.New(append(members, inventory.Member{Name: "edge", Firewall: edge}), inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	req := request("198.51.100.5", "203.0.113.10", "tcp/443")
	tr, err := inv.Locate(req)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range tr.Crossings {
		dst, ok := want[c.Cluster]
		if !ok {
			continue
		}
		if len(c.Upstream) != 1 || c.Upstream[0].Translated.Dst.String() != dst || !c.Upstream[0].Original.Equal(req.Space()) {
			t.Fatalf("%s should receive %s: %+v", c.Cluster, dst, c.Upstream)
		}
		delete(want, c.Cluster)
	}
	if len(want) != 0 {
		t.Fatalf("missing downstream clusters %v", want)
	}
}

// The next hop is selected by service on a physical interface. Its VR name
// on the receiving device is independent of the originating VR name.
func TestLocate_PolicyNextHopWithoutNAT(t *testing.T) {
	t.Parallel()
	permit := firemon.SecurityRuleSpec{ID: "permit", Action: firemon.ActionPermit}
	cfg := firewall(t, []link{{"lan", "users", "10.1.0.1/24"}, {"wan", "outside", "198.51.100.1/30"}, {"link", "transit", "192.0.2.1/30"}}, []route{{"0.0.0.0/0", "198.51.100.2"}}, permit).Config()
	cfg.Services = []firemon.Service{{Name: "https", Entries: []firemon.ServiceEntry{firemon.PortEntry(6, traffic.Port(443))}}}
	cfg.PolicyBindings = []firemon.PolicyBinding{{Policy: "inspect", Interface: "lan"}}
	cfg.PolicyRoutes = []firemon.PolicyRoute{{Policy: "inspect", ID: "web", Interface: "link", NextHop: netip.MustParseAddr("192.0.2.2"), Services: []string{"https"}}}
	edge, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name                     string
		duplicate, loop, noRoute bool
	}{{name: "one receiver"}, {name: "overlapping next-hop addresses", duplicate: true}, {name: "forwarding cycle", loop: true}, {name: "receiver without a route", noRoute: true}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			members := []inventory.Member{{Name: "edge", Firewall: edge}}
			nextHop := "203.0.113.2"
			if tc.loop {
				nextHop = "192.0.2.1"
			}
			core := firewall(t, []link{{"in", "transit", "192.0.2.2/30"}, {"out", "outside", "203.0.113.1/30"}}, []route{{"0.0.0.0/0", nextHop}}).Config()
			core.VirtualRouters, core.Semantics.DefaultVirtualRouter = []firemon.VirtualRouter{{Name: "downstream"}}, "downstream"
			core.Routes[0].VirtualRouter = "downstream"
			for i := range core.Interfaces {
				core.Interfaces[i].VirtualRouter = "downstream"
			}
			if tc.noRoute {
				core.Routes = nil
			}
			if tc.loop {
				core.Rules = []firemon.SecurityRuleSpec{permit}
				// The edge forwards the returning packets over the same PBR gateway.
				loopConfig := edge.Config()
				loopConfig.PolicyBindings = append(loopConfig.PolicyBindings, firemon.PolicyBinding{Policy: "inspect", Interface: "link"})
				var e error
				members[0].Firewall, e = firemon.Compile(loopConfig)
				if e != nil {
					t.Fatal(e)
				}
			}
			downstream, err := firemon.Compile(core)
			if err != nil {
				t.Fatal(err)
			}
			members = append(members, inventory.Member{Name: "core", Firewall: downstream})
			if tc.duplicate {
				members = append(members, inventory.Member{Name: "other", Firewall: downstream})
			}
			inv, err := inventory.New(members, inventory.Options{})
			if err != nil {
				t.Fatal(err)
			}
			req := request("10.1.0.5", "8.8.8.8", "tcp/80,tcp/443")
			tr, err := inv.Locate(req)
			if err != nil {
				t.Fatal(err)
			}
			flows := access.Flows(tr, nil, []traffic.AddressSet{req.Src}, []traffic.AddressSet{req.Dst}, req.Service)
			if tc.loop || tc.duplicate {
				if tr.Verdict != query.VerdictIndeterminate || len(flows) != 1 || flows[0].Status != access.FlowIndeterminate {
					t.Fatalf("unresolved forwarding reported as a settled flow: %v %+v", tr.Verdict, flows)
				}
				for _, c := range tr.Crossings {
					if !c.Incomplete || c.ForwardingIssue == "" || len(c.Crossed) > 0 {
						t.Fatalf("unsafe crossing: %+v", c)
					}
				}
				return
			}
			if tr.Verdict != query.VerdictPartial || len(tr.Crossings) != 2 || len(flows) != 1 || flows[0].Status != access.FlowNeedChange {
				t.Fatalf("downstream denial missing: %v %+v", tr.Verdict, flows)
			}
			for _, c := range tr.Crossings {
				if tc.noRoute && c.Cluster == "core" {
					if len(c.Dropped) != 1 || c.Dropped[0].Service.String() != "tcp/443" || len(c.Crossed) > 0 || c.Unrouted.String() != "8.8.8.8" {
						t.Fatalf("lost drop: %+v", c)
					}
					continue
				}
				if c.Cluster == "core" && (len(c.Paths) != 1 || c.Paths[0].Ingress != "in" || c.Paths[0].VirtualRouter != "downstream" || c.Paths[0].Original.Service.String() != "tcp/443") {
					t.Fatalf("wrong physical arrival: %+v", c.Paths)
				}
			}
		})
	}
}

// A destination owner can be located independently before the next-hop walk.
// It cannot evaluate the original source when the upstream SNAT is unsettled.
func TestUnknownSourceNATStopsAtGateway(t *testing.T) {
	t.Parallel()
	cfg := edgeConfig()
	cfg.Semantics.NATOrder = firemon.NATOrderSeparate
	host := func(s string) firemon.AddressRef {
		return firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr(s)))
	}
	cfg.NATRules = []firemon.NATRuleSpec{{ID: "unresolved", Source: []firemon.AddressRef{host("203.0.113.5")},
		TranslatedSource: firemon.Translation{Mode: firemon.TranslationModeAddress, Addresses: []firemon.AddressRef{host("2001:db8::7")}}}}
	rule := firemon.SecurityRuleSpec{ID: "permit", Action: firemon.ActionPermit}
	cfg.Rules = []firemon.SecurityRuleSpec{rule}
	edge, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	core := firewall(t, []link{{"c0", "transit", "10.0.0.2/30"}, {"c1", "servers", "10.2.0.1/16"}},
		[]route{{"0.0.0.0/0", "10.0.0.1"}}, rule)
	inv, err := inventory.New([]inventory.Member{{Name: "core", Firewall: core}, {Name: "edge", Firewall: edge}}, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	r := request("203.0.113.5-203.0.113.6", "10.2.0.9", "tcp/443")
	r.Strict = true
	tr, err := inv.Locate(r)
	if err != nil {
		t.Fatal(err)
	}
	known, unknown := request("203.0.113.6", "10.2.0.9", "tcp/443"), request("203.0.113.5", "10.2.0.9", "tcp/443")
	flows := access.Flows(tr, nil, []traffic.AddressSet{unknown.Src, known.Src}, []traffic.AddressSet{r.Dst}, r.Service)
	if len(flows) != 2 || flows[0].Status != access.FlowIndeterminate || len(flows[0].Hops) != 1 || flows[0].Hops[0].Cluster != "edge" ||
		flows[1].Status != access.FlowAllowed || len(flows[1].Hops) != 2 {
		t.Fatalf("reported hops for unknown and known sources: %+v", flows)
	}
	for _, c := range tr.Crossings {
		if c.Cluster == "core" {
			for _, p := range c.Paths {
				if p.Original.Overlaps(unknown.Space()) {
					t.Fatalf("core received guessed packet: %s", p.Original)
				}
			}
		}
	}
}

func TestTranslatedClientPartition(t *testing.T) {
	rule := firemon.SecurityRuleSpec{ID: "srv", From: []string{"transit"}, To: []string{"servers"}, Action: firemon.ActionPermit,
		Source: []firemon.AddressRef{firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr("198.51.100.5")))}}
	a := access.NewAnalyzer(natLab(t, rule))
	for _, tc := range []struct {
		source string
		want   query.Verdict
	}{
		{"198.51.100.4/31", query.VerdictPartial},
		{"198.51.100.5", query.VerdictAllowed},
		{"198.51.100.4", query.VerdictDenied},
	} {
		r, err := a.Evaluate(t.Context(), request(tc.source, "203.0.113.10", "tcp/443"))
		if err != nil || r.Verdict != tc.want {
			t.Errorf("source %s: got %s, %v, want %s", tc.source, r.Verdict, err, tc.want)
		}
	}
}

// Either policy route selects the same gateway. Even with no user supplied,
// the gateway has to receive the packet and its denial must count.
func TestPolicyRouteFoldKeepsTransitDenial(t *testing.T) {
	t.Parallel()
	edge := firewall(t, []link{
		{"lan", "users", "10.1.0.1/24"}, {"wan", "outside", "198.51.100.1/30"}, {"link", "transit", "192.0.2.1/30"},
	}, []route{{"0.0.0.0/0", "198.51.100.2"}}, firemon.SecurityRuleSpec{ID: "permit", Action: firemon.ActionPermit}).Config()
	core := firewall(t, []link{{"in", "transit", "192.0.2.2/30"}, {"out", "outside", "203.0.113.1/30"}},
		[]route{{"0.0.0.0/0", "203.0.113.2"}}, firemon.SecurityRuleSpec{ID: "stop", Action: firemon.ActionDeny})
	edge.PolicyBindings = []firemon.PolicyBinding{{Policy: "inspect", Interface: "lan"}}
	fallback := firemon.PolicyRoute{Policy: "inspect", ID: "fallback", Interface: "link", NextHop: netip.MustParseAddr("192.0.2.2")}
	ops := fallback
	ops.ID = "ops"
	ops.Conditions = []firemon.Condition{firemon.Criterion(firemon.ConditionUser, "user ops", "ops")}
	for _, rules := range [][]firemon.PolicyRoute{{fallback}, {ops, fallback}} {
		edge.PolicyRoutes = rules
		fw, err := firemon.Compile(edge)
		if err != nil {
			t.Fatal(err)
		}
		inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: fw}, {Name: "core", Firewall: core}}, inventory.Options{})
		if err != nil {
			t.Fatal(err)
		}
		for _, strict := range []bool{true, false} {
			req := request("10.1.0.5", "198.51.100.80", "tcp/443")
			req.Strict = strict
			r, err := access.NewAnalyzer(inv).Evaluate(t.Context(), req)
			if err != nil {
				t.Fatal(err)
			}
			if r.Verdict != query.VerdictDenied || r.Disposition != access.ChangeRequired || len(r.Trace.Crossings) != 2 {
				t.Fatalf("%d PBR rules, strict=%t: %v %s, %d crossings", len(rules), strict, r.Verdict, r.Disposition, len(r.Trace.Crossings))
			}
			paths := r.Trace.Crossings[0].Paths
			if len(paths) != 1 || paths[0].PolicyNextHop != fallback.NextHop || len(paths[0].Conditions) != 0 ||
				(len(rules) == 2 && paths[0].PolicyRoute != "") || r.Trace.Crossings[1].Verdict != query.VerdictDenied {
				t.Fatalf("unexpected crossing evidence: %+v", r.Trace.Crossings)
			}
		}
	}
}
