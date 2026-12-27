package query_test

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"sync"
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

func TestDeviceDNSViewIsolation(t *testing.T) {
	t.Parallel()
	block := deny("block", "trust", "dmz", "", "", "https")
	block.Destination = []firemon.AddressRef{firemon.NamedAddress("cdn")}
	cfg := lab(firemon.AddressStageOriginal, block, permit("pass", "", "", "", ""))
	cfg.Semantics.DeviceResolvedFQDN = true
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ip, other := netip.MustParseAddr("172.16.0.10"), netip.MustParseAddr("172.16.0.12")
	makeEngine := func(address netip.Addr) *query.Engine {
		return query.New(fw, query.Options{DeviceDNS: []firemon.DeviceDNSRecord{
			{Name: "cdn.example.com", Addresses: []netip.Addr{address}, ObservedAt: at, ExpiresAt: at.Add(time.Hour)},
		}})
	}
	first, peer := makeEngine(ip), makeEngine(other)
	q := req(t, "10.0.0.9", "172.16.0.10", "tcp/443")
	q.Strict = true
	q.At = time.Time{}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for _, tc := range []struct {
				e    *query.Engine
				want query.Verdict
			}{
				{first.At(at), query.VerdictDenied},
				{first.At(at), query.VerdictDenied},
				{peer.At(at), query.VerdictAllowed},
				{first.At(at.Add(time.Hour)), query.VerdictIndeterminate},
				{first.At(at.Add(-time.Second)), query.VerdictIndeterminate},
				{first.At(at), query.VerdictDenied},
			} {
				got, err := tc.e.QueryContext(t.Context(), q)
				if err != nil || got.Verdict != tc.want {
					t.Errorf("DNS view %+v, %v, want %s", got, err, tc.want)
					return
				}
			}
		})
	}
	wg.Wait()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := first.At(at).QueryContext(ctx, q); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled query: %v", err)
	}
	got, err := first.At(at).QueryContext(query.WithWorkBudget(t.Context(), 1), q)
	if err != nil || !got.Incomplete || got.Verdict != query.VerdictIndeterminate {
		t.Fatalf("budget exhausted on cached view: %+v, %v", got, err)
	}
}

func TestDeviceDNSExcludesBothSidesOfEarlierDeny(t *testing.T) {
	t.Parallel()
	block := deny("block", "trust", "dmz", "", "", "https")
	block.Source = []firemon.AddressRef{firemon.InlineAddress(firemon.FQDNEntry("client.test"))}
	block.Destination = []firemon.AddressRef{firemon.NamedAddress("cdn")}
	cfg := lab(firemon.AddressStageOriginal, block, permit("pass", "", "", "", ""))
	cfg.Semantics.DeviceResolvedFQDN = true
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	records := []firemon.DeviceDNSRecord{
		{Name: "client.test", Addresses: []netip.Addr{netip.MustParseAddr("10.0.0.8")}, ObservedAt: at, ExpiresAt: at.Add(time.Hour)},
		{Name: "cdn.example.com", Addresses: []netip.Addr{netip.MustParseAddr("172.16.0.12")}, ObservedAt: at, ExpiresAt: at.Add(time.Hour)},
	}
	e := query.New(fw, query.Options{DeviceDNS: records})
	q := req(t, "10.0.0.9", "172.16.0.10", "tcp/443")
	q.At, q.Strict = at, true
	got, err := e.Query(q)
	if err != nil || got.Verdict != query.VerdictAllowed || len(got.Paths) != 1 {
		t.Fatalf("expected a fallback permit: %v, %v", got, err)
	}
	want := []query.DNSExclusion{{RuleID: "block", RuleNumber: 1, Side: "source", Name: records[0].Name}, {RuleID: "block", RuleNumber: 1, Side: "destination", Name: records[1].Name}}
	if path := got.Paths[0]; !slices.Equal(path.DNSExclusions, want) || len(path.DeviceDNS) != 2 {
		t.Fatalf("missing two-sided negative DNS evidence: %+v, %+v", path.DNSExclusions, path.DeviceDNS)
	}
	q.Service = svc(t, "tcp/80")
	if got, err = e.Query(q); err != nil || len(got.Paths[0].DeviceDNS) != 0 {
		t.Fatalf("irrelevant DNS evidence: %v, %v", got, err)
	}
}
