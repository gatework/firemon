package oracle_test

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/oracle"
	"github.com/gatework/firemon/traffic"
)

// blockLoop distinguishes already denied traffic from an incomplete proof.
// Both an unchanged verdict and a reviewed change must deny the probe.
func blockLoop(d device, address netip.Addr, port uint16) loopResult {
	res := loopResult{candidates: 1, attempts: 1}
	svc := traffic.NewService(traffic.ProtocolTCP, traffic.AnyPort(), traffic.Port(port))
	in := design.Intent{Src: traffic.AnyAddress(), Dst: host(address), Service: svc}
	bp, err := d.planner().PlanBlock(in)
	if err != nil {
		res.failures = []string{err.Error()}
		return res
	}
	after := d.fw
	switch bp.Status {
	case design.StatusNoChange:
		if !bp.Verified || len(bp.Changes) != 0 || bp.VerifyBefore(d.fw, at) != nil {
			res.failures = []string{"invalid no-change proof"}
			return res
		}
		res.unchanged++
	case design.StatusIndeterminate, design.StatusConflict:
		res.refused++
		if bp.Ready() || len(bp.Changes) != 0 {
			res.failures = []string{"unsettled block exposed changes"}
		}
		return res
	case design.StatusChange:
		after, err = replayChange(d, bp.Plan, &res)
		if err != nil {
			res.failures = []string{err.Error()}
			return res
		}
	case design.StatusUnset:
		res.failures = []string{"missing block decision"}
		return res
	}
	testBlockPackets(d.fw, after, address, port, &res)
	return res
}

func testBlockPackets(before, after *firemon.Firewall, address netip.Addr, port uint16, res *loopResult) {
	src := netip.MustParseAddr("192.0.2.1")
	if address.Is6() {
		src = netip.MustParseAddr("2001:db8::1")
	}
	zones := zoneNames(before)
	probe := oracle.Packet{Src: src, Dst: address, Protocol: traffic.ProtocolTCP, SrcPort: 40000, DstPort: port}
	for _, from := range zones {
		for _, to := range zones {
			probe.From, probe.To = from, to
			res.packets++
			if v := oracle.Decide(after, probe, at); v.Rule == nil || v.Action() != firemon.ActionDeny || !v.Settled() {
				res.failures = append(res.failures, "block not independently confirmed")
				return
			}
		}
	}
	if before == after {
		return
	}
	for _, r := range before.Rules() {
		if r.Ignored() {
			continue
		}
		for _, p := range boundaryPackets(r, zones) {
			if p.Dst == address && p.Protocol == traffic.ProtocolTCP && p.DstPort == port {
				continue
			}
			res.packets++
			if !sameTreatment(oracle.Decide(before, p, at), oracle.Decide(after, p, at)) {
				res.failures = append(res.failures, fmt.Sprintf("block changed a neighbouring packet %v", p))
				return
			}
		}
	}
}

func TestBlockLoop_Fixtures(t *testing.T) {
	t.Parallel()
	for _, vendor := range []string{"hillstone", "paloalto"} {
		t.Run(vendor, func(t *testing.T) {
			t.Parallel()
			d, ok := loadDevice(t, filepath.Join("..", "..", "vendors", vendor, "testdata", "basic.conf"))
			if !ok {
				t.Fatal("fixture not recognised")
			}
			r := blockLoop(d, netip.MustParseAddr("172.16.0.10"), 443)
			reportLoop(t, r)
			if r.restored != 1 {
				t.Error("fixture did not exercise verified block and rollback")
			}
		})
	}
}

// TestBlockLoop_Corpus prints aggregate outcomes only.
func TestBlockLoop_Corpus(t *testing.T) {
	t.Parallel()
	checkChangeViews(t, func(d device) loopResult {
		return blockLoop(d, netip.MustParseAddr("203.0.113.66"), 445)
	})
}
