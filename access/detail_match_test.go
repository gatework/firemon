package access_test

import (
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func detailAssessment(t *testing.T, cfg *firemon.Config, req query.Request, dns ...firemon.DeviceDNSRecord) access.ClusterAssessment {
	t.Helper()
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	inv, err := inventory.New([]inventory.Member{{Name: "fw", Firewall: fw, DeviceDNS: dns}}, inventory.Options{Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := inv.Locate(req)
	if err != nil {
		t.Fatal(err)
	}
	fws := map[string]*firemon.Firewall{"fw": fw}
	var dst []traffic.AddressSet
	if !req.Dst.IsEmpty() {
		dst = []traffic.AddressSet{req.Dst}
	}
	a := access.Build(nil, tr, fws, nil).WithFlowMatrix(tr, fws, []traffic.AddressSet{req.Src}, dst, req.Service, 0)
	if len(a.Firewalls) != 1 || len(a.Firewalls[0].Rules) == 0 {
		t.Fatalf("missing rule evidence, verdict=%s", a.Verdict)
	}
	return a.Firewalls[0]
}

func TestRuleMatchNestedMembersKeepEachOperandIndependent(t *testing.T) {
	t.Parallel()
	r := rule("permit", firemon.ActionPermit, "lan", "wan", "", "", "services")
	r.Source = []firemon.AddressRef{firemon.NamedAddress("all")}
	r.Destination = []firemon.AddressRef{firemon.NamedAddress("all")}
	cfg := site(r).Config()
	entries := []firemon.AddressEntry{
		firemon.PrefixEntry(prefix("10.1.0.0/16")), firemon.PrefixEntry(prefix("198.51.100.0/24")), firemon.PrefixEntry(prefix("203.0.113.7/32")),
	}
	exclude := entries[0]
	exclude.Exclude = true
	cfg.Addresses = []firemon.Address{{Name: "hosts", Entries: entries}}
	cfg.AddressGroups = []firemon.AddressGroup{
		{Name: "all", Members: []string{"allowed", "external"}},
		{Name: "allowed", Members: []string{"hosts"}},
		{Name: "external", Members: []string{"hosts"}, Entries: []firemon.AddressEntry{exclude}},
	}
	cfg.Services[0].Entries = append(cfg.Services[0].Entries, firemon.PortEntry(6, traffic.Port(444)))
	cfg.ServiceGroups = []firemon.ServiceGroup{{Name: "services", Members: []string{"web", "ssh"}}, {Name: "web", Members: []string{"https"}}}
	s := requestSpace(t, "10.1.0.7", "198.51.100.1", "tcp/443")
	f := detailAssessment(t, cfg, query.Request{Src: s.Src, Dst: s.Dst, Service: s.Service})
	if f.Status != access.StatusFullMatch {
		t.Fatalf("status %v", f.Status)
	}
	// The wire representation carries the same per-value evidence as text.
	payload, err := json.Marshal(f.Rules[0])
	if err != nil {
		t.Fatal(err)
	}
	var d access.RuleDetail
	if err := json.Unmarshal(payload, &d); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		object access.Object
		want   string
	}{
		{d.Source[0], "10.1.0.0/16"}, {d.Destination[0], "198.51.100.0/24"}, {d.Services[0], "tcp/443"},
	} {
		child := tc.object.Members[0]
		if !tc.object.Group || !tc.object.Matched || !child.Matched || !child.Members[0].Matched || !slices.Equal(child.Members[0].MatchedValues, []string{tc.want}) {
			t.Errorf("wanted %s in nested evidence %+v", tc.want, tc.object)
		}
	}
	if d.Source[0].Members[1].Matched || !d.Destination[0].Members[1].Matched || d.Services[0].Members[1].Matched {
		t.Errorf("wrong sibling or excluded value marked: %+v", d)
	}
}

func TestRuleMatchExplicitApplicationGroupAndInference(t *testing.T) {
	t.Parallel()
	r := rule("group-rule", firemon.ActionPermit, "lan", "wan", "", "")
	r.Conditions = []firemon.Condition{firemon.ApplicationCondition("Secure")}
	r.DefaultPorts = true
	cfg := site(r).Config()
	cfg.Applications = firemon.ServiceBook{"ssh": {firemon.PortEntry(6, traffic.Port(22))}, "ssl": {firemon.PortEntry(6, traffic.Port(443))}}
	cfg.ApplicationGroups = map[string][]string{"secure": {"web", "ssh"}, "web": {"ssl"}}
	cfg.AddSource(firemon.SourceApplicationGroup, "web", "group web ssl")
	cfg.AddSource(firemon.SourceApplicationGroup, "secure", "group secure web ssh")
	s := requestSpace(t, "10.1.0.7", "198.51.100.1", "tcp/443")
	req := query.Request{Src: s.Src, Dst: s.Dst, Service: s.Service, Applications: []string{"web"}}
	f := detailAssessment(t, cfg, req)
	d := f.Rules[0]
	g := d.ApplicationObjects[0]
	if !g.Group || !g.Matched || !g.Members[0].Matched || !slices.Equal(g.Members[0].Members[0].MatchedValues, []string{"ssl"}) || g.Members[1].Matched || !d.Services[0].Matched ||
		len(d.MatchedRequests) != 1 || !slices.Equal(d.MatchedRequests[0].Applications, []string{"ssl"}) || !slices.Equal(d.ObjectLines, []string{"group web ssl", "group secure web ssh"}) {
		t.Fatalf("missing application member evidence: %+v", d)
	}
	req.Applications = nil
	f = detailAssessment(t, cfg, req)
	d = f.Rules[0]
	if len(d.MatchedRequests) != 0 || d.ApplicationObjects[0].Matched || d.Services[0].Matched || len(f.Paths[0].ConditionalHits) != 1 || !f.Paths[0].AppDecisive {
		t.Fatalf("inference credited as explicit match: %+v", d)
	}
}

func TestRuleMatchDomainAndDeviceDNS(t *testing.T) {
	t.Parallel()
	r := rule("domain", firemon.ActionPermit, "lan", "wan", "", "", "https")
	r.Destination = []firemon.AddressRef{firemon.NamedAddress("sites")}
	cfg := site(r).Config()
	cfg.AddressGroups = []firemon.AddressGroup{{Name: "sites", Members: []string{"hosts", "literal"}}}
	cfg.Addresses = []firemon.Address{
		{Name: "hosts", Entries: []firemon.AddressEntry{firemon.FQDNEntry("*.example.test"), firemon.FQDNEntry("another.test")}},
		{Name: "literal", Entries: []firemon.AddressEntry{firemon.PrefixEntry(prefix("198.51.100.42/32"))}},
	}
	s := requestSpace(t, "10.1.0.7", "198.51.100.1", "tcp/443")
	req := query.Request{Src: s.Src, DstDomains: []string{"api.example.test"}, Service: s.Service}
	d := detailAssessment(t, cfg, req).Rules[0].Destination[0]
	if !d.Matched || !slices.Equal(d.Members[0].MatchedValues, []string{"*.example.test"}) || d.Members[1].Matched {
		t.Fatalf("symbolic match credited literal: %+v", d)
	}
	cfg.Semantics.DeviceResolvedFQDN = true
	cfg.Addresses[0].Entries[0] = firemon.FQDNEntry("api.example.test")
	req.DstDomains, req.Dst = nil, s.Dst
	rec := firemon.DeviceDNSRecord{Name: "api.example.test", Addresses: []netip.Addr{netip.MustParseAddr("198.51.100.1")}, ObservedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)}
	f := detailAssessment(t, cfg, req, rec)
	d = f.Rules[0].Destination[0]
	if !d.Matched || !slices.Equal(d.Members[0].MatchedValues, []string{"api.example.test"}) || len(f.Paths[0].DeviceDNS) != 1 {
		t.Fatalf("installed record not credited: %+v", d)
	}
	rec.ExpiresAt = now
	f = detailAssessment(t, cfg, req, rec)
	if f.Rules[0].Destination[0].Matched || len(f.Paths[0].DeviceDNS) != 0 {
		t.Fatal("expired device observation marked as a match")
	}
}
