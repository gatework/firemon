package inventory_test

import (
	"net/netip"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// The independently labelled packets are the public listener and the private
// server in natLab. The next member must receive the rewritten destination
// and port, and must still be able to distinguish the two original clients.
func TestPublishedServiceHandoff(t *testing.T) {
	t.Parallel()
	host := func(ip string) []firemon.AddressRef {
		return []firemon.AddressRef{firemon.InlineAddress(firemon.HostEntry(netip.MustParseAddr(ip)))}
	}
	inv := natLab(t,
		firemon.SecurityRuleSpec{ID: "blocked-client", Action: firemon.ActionDeny, Source: host("198.51.100.6")},
		firemon.SecurityRuleSpec{ID: "server", Action: firemon.ActionPermit, Destination: host("10.2.0.9"),
			ServiceEntries: []firemon.ServiceEntry{firemon.PortEntry(6, traffic.Port(8443))}},
	)
	for _, tc := range []struct {
		client, rule string
		verdict      query.Verdict
	}{
		{"198.51.100.5", "server", query.VerdictAllowed},
		{"198.51.100.6", "blocked-client", query.VerdictDenied},
	} {
		q := request(tc.client, "203.0.113.10", "tcp/443")
		before := q.Space()
		after := request(tc.client, "10.2.0.9", "tcp/8443").Space()
		tr, err := inv.Locate(q)
		if err != nil {
			t.Fatal(err)
		}
		if tr.Verdict != tc.verdict || len(tr.Crossings) != 2 || len(tr.CoverageGaps) != 0 ||
			seqOf(tr, "edge") != 1 || seqOf(tr, "core") != 2 {
			t.Fatalf("%s: verdict=%s crossings=%d gaps=%d", tc.client, tr.Verdict, len(tr.Crossings), len(tr.CoverageGaps))
		}
		for _, c := range tr.Crossings {
			if len(c.Paths) != 1 {
				t.Fatalf("%s: got %d paths on %s", tc.client, len(c.Paths), c.Firewall)
			}
			p := c.Paths[0]
			if len(p.Decisions) != 1 || p.Decisions[0].Rule == nil || !p.Leaving().Equal(after) {
				t.Fatalf("%s: unexpected decision or outgoing packet on %s", tc.client, c.Firewall)
			}
			switch c.Firewall {
			case "edge":
				if p.Ingress != "e0" || p.Egress != "e1" || !p.Original.Equal(before) || !p.Policy.Equal(before) ||
					p.DestinationNAT == nil || p.DestinationNAT.Rule == nil || p.DestinationNAT.Rule.Spec().ID != "pub" ||
					p.Decisions[0].Rule.ID() != "in" || c.Verdict != query.VerdictAllowed || len(c.Upstream) != 0 {
					t.Fatalf("%s: edge must enforce the public tuple and forward via pub", tc.client)
				}
			case "core":
				if p.Ingress != "c0" || p.Egress != "c2" || !p.Original.Equal(after) || !p.Policy.Equal(after) ||
					p.DestinationNAT != nil || p.Decisions[0].Rule.ID() != tc.rule || c.Verdict != tc.verdict ||
					len(c.Upstream) != 1 || c.Upstream[0].Cluster != "edge" || !c.Upstream[0].Original.Equal(before) || !c.Upstream[0].Translated.Equal(after) {
					t.Fatalf("%s: core must enforce the private tuple via %s", tc.client, tc.rule)
				}
			default:
				t.Fatalf("unexpected firewall %s", c.Firewall)
			}
		}
	}
}
