package design

import (
	"errors"
	"net/netip"
	"testing"

	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func TestAccessProofRequiresAllPathsAndPreservesDenies(t *testing.T) {
	t.Parallel()
	space := traffic.Space{
		Src:     traffic.NewAddressSet(netip.MustParsePrefix("192.0.2.10/32")),
		Dst:     traffic.NewAddressSet(netip.MustParsePrefix("198.51.100.20/32")),
		Service: traffic.PortService(traffic.ProtocolTCP, traffic.Port(443)),
	}
	region := traffic.NewRegion(space)
	path := func(outcome query.Outcome) query.Path {
		return query.Path{From: "trust", To: "outside", Policy: space, Decisions: []query.Decision{{Outcome: outcome, Space: region}}}
	}
	res := &query.Result{Paths: []query.Path{path(query.OutcomePermit), path(query.OutcomeDeny)}}
	need := accessGap{from: "trust", to: "outside", trafficToPermit: region}
	if err := checkAccessGaps(res, []accessGap{need}); !errors.Is(err, ErrNeedNotOpened) {
		t.Fatalf("one permissive exit satisfied opening proof: %v", err)
	}
	need.trafficToPermit, need.conflict = traffic.Region{}, region
	if err := checkAccessGaps(res, []accessGap{need}); !errors.Is(err, ErrConflictOpened) {
		t.Fatalf("one restrictive exit satisfied deny preservation: %v", err)
	}
}
