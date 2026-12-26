package paloalto_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

const forwardingLab = `set zone trust network layer3 ethernet1/2
set zone dmz network layer3 ethernet1/1
set network interface ethernet ethernet1/2 layer3 ip 10.0.0.1/24
set network interface ethernet ethernet1/1 layer3 ip 172.16.0.1/24
set network virtual-router default interface [ ethernet1/1 ethernet1/2 ]
`

func labRequest() query.Request {
	src := traffic.NewAddressSet(netip.MustParsePrefix("10.0.0.2/32"))
	dst := traffic.NewAddressSet(netip.MustParsePrefix("172.16.0.10/32"))
	return query.Request{Src: src, Dst: dst, Service: traffic.PortService(traffic.ProtocolTCP, traffic.Port(22))}
}

func queryLab(t *testing.T, e *query.Engine, req query.Request, want query.Verdict) *query.Result {
	t.Helper()
	res, err := e.Query(req)
	if err != nil || res.Verdict != want {
		t.Fatalf("query %+v: got %+v, %v; want %v", req, res, err, want)
	}
	return res
}

func TestApplicationGroupsRespectScopeIdentityAndDefaultPorts(t *testing.T) {
	t.Parallel()
	cfg, fw := compileSet(t, forwardingLab+`set application-group local members ssh
set shared application-group local members web-browsing
set shared application-group outer members [ local ssl ]
set rulebase security rules block application outer
set rulebase security rules block service application-default
set rulebase security rules block action deny
set rulebase security rules permit action allow
`)
	if src := cfg.Source[firemon.SourceKey(firemon.SourceApplicationGroup, "local")]; !slices.Equal(src, []string{"set application-group local members ssh"}) {
		t.Fatalf("shadowed definition in evidence: %v", src)
	}
	members, ok := fw.ApplicationGroupMembers("OUTER")
	if !ok || !slices.Equal(members, []string{"local", "ssh", "ssl"}) {
		t.Fatalf("members %v, known %v", members, ok)
	}
	e := query.New(fw, query.Options{})
	req := labRequest()
	queryLab(t, e, req, query.VerdictDenied)
	req.Strict = true
	queryLab(t, e, req, query.VerdictIndeterminate)
	req.Applications = []string{"SSH"}
	queryLab(t, e, req, query.VerdictDenied)
	req.Service = traffic.PortService(traffic.ProtocolTCP, traffic.Port(2222))
	queryLab(t, e, req, query.VerdictAllowed)
	req.Applications = []string{"web-browsing"}
	req.Service = traffic.AnyService()
	queryLab(t, e, req, query.VerdictAllowed)
	req.Applications = []string{"outer"}
	got := queryLab(t, e, req, query.VerdictDenied)
	if len(got.Paths) != 2 || got.Paths[0].Application != "outer" || !slices.Equal(got.Paths[0].AppFamily, []string{"ssh"}) || !got.Paths[0].Original.Service.Equal(labRequest().Service) {
		t.Fatalf("group did not retain member scope: %+v", got.Paths)
	}
}

func TestUnresolvedApplicationGroupsNeverSkipAnEarlierDeny(t *testing.T) {
	t.Parallel()
	for _, def := range []string{
		"set application-group g members [ ssh g2 ]\nset application-group g2 members g",
		"set application-filter f category networking\nset application-group g members f",
		"set application-group g members [ missing ssl ]",
	} {
		_, fw := compileSet(t, forwardingLab+def+`
set rulebase security rules deny application g
set rulebase security rules deny action deny
set rulebase security rules permit action allow
`)
		if !fw.Rules()[0].ApplicationsIncomplete() {
			t.Fatalf("accepted incomplete group %q", def)
		}
		e := query.New(fw, query.Options{})
		req := labRequest()
		for _, app := range []string{"ssh", "web-browsing", "g"} {
			req.Applications = []string{app}
			queryLab(t, e, req, query.VerdictIndeterminate)
		}
	}
}

func TestDeviceDNSIndependentOfClientAndTimeBounded(t *testing.T) {
	t.Parallel()
	_, fw := compileSet(t, forwardingLab+`set address backend fqdn api.example.test
set address-group servers static backend
set rulebase security rules block destination servers
set rulebase security rules block action deny
set rulebase security rules permit action allow
`)
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	first, second, third := netip.MustParseAddr("172.16.0.10"), netip.MustParseAddr("172.16.0.11"), netip.MustParseAddr("172.16.0.12")
	records := []firemon.DeviceDNSRecord{
		{Name: "API.example.test.", Addresses: []netip.Addr{first, second}, ObservedAt: start, ExpiresAt: start.Add(time.Hour)},
		{Name: "api.example.test", Addresses: []netip.Addr{third}, ObservedAt: start.Add(time.Minute), ExpiresAt: start.Add(2 * time.Minute)},
	}
	e := query.New(fw, query.Options{DeviceDNS: records})
	records[0].Addresses[0] = third
	req := labRequest()
	req.At = start
	got := queryLab(t, e, req, query.VerdictDenied)
	if len(got.Paths[0].DeviceDNS) != 1 || got.Paths[0].DeviceDNS[0].Name != "api.example.test" {
		t.Fatal("missing device DNS evidence")
	}
	req.At = start.Add(time.Minute)
	queryLab(t, e, req, query.VerdictAllowed)
	req.At = start.Add(2 * time.Minute)
	queryLab(t, e, req, query.VerdictIndeterminate)
	req.At = start.Add(-time.Second)
	queryLab(t, e, req, query.VerdictIndeterminate)
	req.At = start
	req.Dst = traffic.AddressSet{}
	req.DstDomains = []string{"alias.example.test"}
	req.Resolved = map[string][]netip.Addr{"alias.example.test": {second}}
	queryLab(t, e, req, query.VerdictDenied)
	req.Resolved["alias.example.test"] = []netip.Addr{first, third}
	queryLab(t, e, req, query.VerdictPartial)
	req.DstDomains = []string{"api.example.test"}
	req.Resolved["api.example.test"] = []netip.Addr{third}
	queryLab(t, e, req, query.VerdictAllowed)
	queryLab(t, query.New(fw, query.Options{}), req, query.VerdictIndeterminate)
	records[1].ObservedAt = start
	queryLab(t, query.New(fw, query.Options{DeviceDNS: records}), req, query.VerdictIndeterminate)
	records[0].Addresses = []netip.Addr{first, {}}
	queryLab(t, query.New(fw, query.Options{DeviceDNS: records[:1]}), req, query.VerdictIndeterminate)
}

func TestSinglePolicyPathDoesNotTreatAGroupAsOneApplication(t *testing.T) {
	t.Parallel()
	_, fw := compileSet(t, forwardingLab+`set application-group remote members [ ssh ssl ]
set rulebase security rules deny application ssh
set rulebase security rules deny action deny
set rulebase security rules fallback action allow
`)
	e := query.New(fw, query.Options{})
	req := labRequest()
	req.Applications = []string{"remote"}
	queryLab(t, e, req, query.VerdictPartial)
	path := e.EvaluateApplication("trust", "dmz", req.Space(), "remote", time.Time{})
	if path.Verdict != query.VerdictIndeterminate || !path.Incomplete {
		t.Fatalf("a single path could not represent both group outcomes, got %v", path.Verdict)
	}
}

func TestUnparsedSchedulePreservesPossibleDeny(t *testing.T) {
	t.Parallel()
	for _, spec := range []string{
		"future-period value",
		"schedule-type recurring daily [ 15:00-24:59 ]",
		"schedule-type recurring daily [ 24:00-24:00 ]",
		"schedule-type recurring daily [ 22:00-05:00 ]",
		"schedule-type recurring weekly monday [ 08:00-07:59 ]",
		"schedule-type non-recurring [ 2027/12/31@23:59-2026/01/01@00:00 ]",
	} {
		t.Run(spec, func(t *testing.T) {
			t.Parallel()
			_, fw := compileSet(t, forwardingLab+"set schedule office "+spec+`
set rulebase security rules first schedule office
set rulebase security rules first action deny
set rulebase security rules fallback action allow
`)
			req := labRequest()
			req.At = time.Date(2026, 2, 1, 10, 0, 0, 0, time.UTC)
			queryLab(t, query.New(fw, query.Options{}), req, query.VerdictIndeterminate)
		})
	}
}

func TestSplitOvernightSchedule(t *testing.T) {
	t.Parallel()
	_, fw := compileSet(t, forwardingLab+`set schedule office schedule-type recurring daily [ 22:00-23:59 00:00-05:00 ]
set rulebase security rules first schedule office
set rulebase security rules first action deny
set rulebase security rules fallback action allow
`)
	e := query.New(fw, query.Options{})
	req := labRequest()
	for _, tc := range []struct {
		hour, minute int
		want         query.Verdict
	}{
		{23, 59, query.VerdictDenied}, {0, 0, query.VerdictDenied},
		{5, 0, query.VerdictDenied}, {5, 1, query.VerdictAllowed},
	} {
		req.At = time.Date(2026, 2, 1, tc.hour, tc.minute, 0, 0, fw.Location())
		queryLab(t, e, req, tc.want)
	}
}
