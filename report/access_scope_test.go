package report_test

import (
	"testing"

	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/report"
	"github.com/gatework/firemon/traffic"
)

func TestOnlyIdenticalEndpointRetainsOneNonTrafficRow(t *testing.T) {
	t.Parallel()
	s, _ := traffic.ParseAddressSet("192.0.2.4")
	svc, _ := traffic.ParseServiceSet("tcp/3030")
	r := (report.Report{}).WithFlowMatrix(inventory.Trace{}, nil, []traffic.AddressSet{s}, []traffic.AddressSet{s}, svc, 1)
	if !r.Settled() || len(r.Flows) != 1 || r.Flows[0].InputIssue != "same_endpoint" || r.Flows[0].Status != report.FlowNoFirewall || r.FlowMatrix.Items[0].Status != report.FlowNoFirewall {
		t.Fatalf("same endpoint %+v", r)
	}
}
