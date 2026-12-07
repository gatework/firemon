package access

import (
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

// Many-to-one upstream NAT can deliver two different clients to identical
// device-local ACL tuples. A pending client must veto a change to that tuple.
func TestPlanCoverageRejectsSharedNATArrival(t *testing.T) {
	t.Parallel()
	cfg := &firemon.Config{Vendor: firemon.VendorPaloAlto, Semantics: firemon.Semantics{InterzoneAction: firemon.ActionDeny}, Zones: []firemon.Zone{{Name: "in"}, {Name: "out"}}}
	fw, err := firemon.Compile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	src, _ := traffic.ParseAddressSet("192.0.2.1")
	dst, _ := traffic.ParseAddressSet("203.0.113.2")
	service, _ := traffic.ParseServiceSet("tcp/3030")
	req := query.Request{Src: src, Dst: dst, Service: service, FromZone: "in", ToZone: "out"}
	inv, err := inventory.New([]inventory.Member{{Name: "edge", Firewall: fw}}, inventory.Options{})
	if err != nil {
		t.Fatal(err)
	}
	tr, err := inv.Locate(req)
	if err != nil {
		t.Fatal(err)
	}
	intent := design.Intent{Src: src, Dst: dst, Service: service, FromZone: "in", ToZone: "out"}
	plans, err := inv.PlanTrace(tr, intent)
	if err != nil || len(plans) != 1 || !plans[0].Plan.Ready() {
		t.Fatalf("translated candidate %v %v", plans, err)
	}
	translated := req.Space()
	pending := requestPart{request: req, space: translated, trace: tr, issue: ReviewIssue{Code: Forwarding}}
	pending.space.Src, _ = traffic.ParseAddressSet("10.0.0.2")
	settled := requestPart{request: req, space: translated, trace: tr, plans: plans}
	settled.space.Src, _ = traffic.ParseAddressSet("10.0.0.1")
	d, err := scopePlans(t.Context(), inv, []requestPart{settled, pending}, intent, true)
	if err != nil || len(d.plans) != 0 || len(d.pending) != 2 {
		t.Fatalf("indistinguishable arrivals yielded %d plans and %d pending scopes: %v", len(d.plans), len(d.pending), err)
	}
	// The other candidate can also lose its local path entirely to a
	// zone-binding conflict. Its observed packet still owns the exclusion.
	conflict := pending
	conflict.trace = inventory.Trace{Crossings: []inventory.Crossing{{Cluster: "edge", ZoneConflicts: []inventory.ZoneConflict{{Space: translated, BoundZone: "out", RouteZone: "other"}}}}}
	guarded, err := scopePlans(t.Context(), inv, []requestPart{settled, conflict}, intent, true)
	if err != nil || len(guarded.plans) != 0 {
		t.Fatalf("zone conflict opened through an indistinguishable packet: %v, %v", guarded.plans, err)
	}

	// Failing to isolate a proposed change does not change a known
	// current denial on the shared rule.
	req.DstDomains = nil
	pending.space.Src = req.Src
	visible := Assessment{}.WithFlowMatrix(tr, map[string]*firemon.Firewall{"edge": fw}, []traffic.AddressSet{req.Src}, []traffic.AddressSet{req.Dst}, req.Service, 1)
	if len(visible.Flows) != 1 || visible.Flows[0].Status != FlowNeedChange {
		t.Fatal("fixture did not locate a deny")
	}
	d.pendingParts = []requestPart{pending}
	d.apply(&visible)
	if visible.Flows[0].Status != FlowNeedChange || visible.FlowMatrix.Items[0].Status != FlowNeedChange {
		t.Fatal("withheld change hid a current denial")
	}
}

func TestResolutionsKeepIndependentTrafficWithIncompleteMember(t *testing.T) {
	t.Parallel()
	src, _ := traffic.ParseAddressSet("192.0.2.1")
	known, _ := traffic.ParseAddressSet("198.51.100.2")
	unknown, _ := traffic.ParseAddressSet("198.51.100.3")
	service := traffic.PortService(traffic.ProtocolTCP, traffic.Port(443))
	req := query.Request{Src: src, Dst: known.Union(unknown), Service: service}
	settled, pending := req.Space(), req.Space()
	settled.Dst, pending.Dst = known, unknown
	gap := inventory.CoverageGap{ClusterID: "partial", Reason: inventory.IncompleteConfiguration}
	wait := requestPart{request: req, space: pending, issue: ReviewIssue{Code: IncompleteEvidence}}
	report := Assessment{NeedsReview: true, CoverageGaps: []inventory.CoverageGap{gap}, PendingScopes: []Scope{wait.display()},
		Trace: inventory.Trace{Crossings: []inventory.Crossing{
			{Cluster: "known", Paths: []query.Path{{Original: settled, Policy: settled,
				Decisions: []query.Decision{{Outcome: query.OutcomePermit, Space: traffic.NewRegion(settled)}}}}},
			{Cluster: "partial", CoverageGap: &gap},
		}}}
	res, err := resolutions(t.Context(), report, req, planCoverage{pendingParts: []requestPart{wait}}, false)
	if err != nil || len(res) != 2 || res[0].Strategy != ReviewNeeded || res[0].Dst != unknown.String() ||
		res[1].Strategy != AlreadySatisfied || res[1].Dst != known.String() {
		t.Fatalf("scoped resolutions %+v, %v", res, err)
	}
}
