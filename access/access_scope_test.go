package access_test

import (
	"testing"

	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/traffic"
)

func TestOnlyIdenticalEndpointRetainsOneNonTrafficRow(t *testing.T) {
	t.Parallel()
	s, _ := traffic.ParseAddressSet("192.0.2.4")
	svc, _ := traffic.ParseServiceSet("tcp/3030")
	r := (access.Assessment{}).WithFlowMatrix(inventory.Trace{}, nil, []traffic.AddressSet{s}, []traffic.AddressSet{s}, svc, 1)
	if !r.NoFirewallTraversal() || len(r.Flows) != 1 || r.Flows[0].InputIssue != "same_endpoint" || r.Flows[0].Status != access.FlowNoFirewall || r.FlowMatrix.Items[0].Status != access.FlowNoFirewall {
		t.Fatalf("same endpoint %+v", r)
	}
}
