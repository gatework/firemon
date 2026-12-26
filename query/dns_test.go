package query_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func TestDeviceDNSExcludesEarlierDeny(t *testing.T) {
	t.Parallel()
	denyAPI := deny("block", "trust", "dmz", "", "", "https")
	denyAPI.Destination = []firemon.AddressRef{firemon.NamedAddress("servers")}
	unrelated := deny("other", "trust", "dmz", "", "", "http")
	unrelated.Destination = []firemon.AddressRef{firemon.InlineAddress(firemon.FQDNEntry("private.test"))}
	cfg := lab(firemon.AddressStageOriginal, unrelated, denyAPI, permit("permit", "", "", "", ""))
	cfg.Semantics.DeviceResolvedFQDN = true
	cfg.AddressGroups = []firemon.AddressGroup{{Name: "servers", Members: []string{"cdn"}}}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ip, other := netip.MustParseAddr("172.16.0.10"), netip.MustParseAddr("172.16.0.12")
	records := []firemon.DeviceDNSRecord{
		{Name: "cdn.example.com", Addresses: []netip.Addr{ip}, ObservedAt: at, ExpiresAt: at.Add(time.Hour)},
		{Name: "cdn.example.com", Addresses: []netip.Addr{other}, ObservedAt: at.Add(time.Minute), ExpiresAt: at.Add(time.Hour)},
		{Name: "private.test", Addresses: []netip.Addr{ip}, ObservedAt: at, ExpiresAt: at.Add(time.Hour)},
	}
	e := query.New(fw, query.Options{DeviceDNS: records})
	q := req(t, "10.0.0.9", "172.16.0.10", "tcp/443")
	q.At = at.Add(time.Minute)
	for _, named := range []bool{false, true} {
		if named {
			q.Dst, q.DstDomains = traffic.AddressSet{}, []string{"alias.test"}
			q.Resolved = map[string][]netip.Addr{"alias.test": {ip}}
		}
		got, err := e.Query(q)
		if err != nil || got.Verdict != query.VerdictAllowed || len(got.Paths) != 1 {
			t.Fatalf("permitted after change: %v %v", got, err)
		}
		p := got.Paths[0]
		want := []query.DNSExclusion{{RuleID: "block", RuleNumber: 2, Side: "destination", Name: "cdn.example.com"}}
		if !slices.Equal(p.DNSExclusions, want) {
			t.Fatalf("missing excluded rule: %v", p.DNSExclusions)
		}
		if len(p.DeviceDNS) != 1 || p.DeviceDNS[0].Name != "cdn.example.com" || !slices.Equal(p.DeviceDNS[0].Addresses, []netip.Addr{other}) {
			t.Fatalf("wrong DNS evidence: %v", p.DeviceDNS)
		}
	}
}
