package oracle_test

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/gatework/netops/v2/change"
	netdevice "github.com/gatework/netops/v2/device"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/oracle"
	"github.com/gatework/firemon/planfile"
	"github.com/gatework/firemon/platform"
	"github.com/gatework/firemon/traffic"
)

// blockLoop blocks one host and port on a firewall and proves the change
// with the oracle: the blocked packets are denied between every pair of
// zones, every other boundary packet decides as before, and the commands
// read back to the prediction.
func blockLoop(d device, host netip.Addr, port uint16) []string {
	svc := traffic.NewService(traffic.ProtocolTCP, traffic.AnyPort(), traffic.Port(port))
	in := design.Intent{Src: traffic.AnyAddress(), Dst: traffic.NewAddressSet(netip.PrefixFrom(host, host.BitLen())), Service: svc}
	pl, err := platform.For(d.fw.Vendor(), platform.Options{})
	if err != nil {
		return []string{err.Error()}
	}
	bp, err := design.New(d.fw, design.Options{Now: func() time.Time { return at }, Naming: pl.Naming, Capabilities: pl.Capabilities}).PlanBlock(in)
	if err != nil {
		return []string{err.Error()}
	}
	if len(bp.Changes) == 0 {
		return nil // already blocked
	}
	if !bp.Verified {
		return []string{"block not verified: " + bp.VerifyError}
	}
	predicted := d.fw.Config()
	if err := design.Apply(predicted, bp.Changes); err != nil {
		return []string{err.Error()}
	}
	after, err := firemon.Compile(predicted)
	if err != nil {
		return []string{err.Error()}
	}
	var failures []string
	zones := zoneNames(d.fw)
	blockedPacket := oracle.Packet{Src: netip.MustParseAddr("192.0.2.1"), Dst: host, Protocol: traffic.ProtocolTCP, SrcPort: 40000, DstPort: port}
	for _, from := range zones {
		for _, to := range zones {
			p := blockedPacket
			p.From, p.To = from, to
			if v := oracle.Decide(after, p, at); v.Action() == firemon.ActionPermit || !v.Settled() {
				failures = append(failures, fmt.Sprintf("%v still not denied (rule %s)", p, name(v.Rule)))
			}
		}
	}
	blocked := traffic.Space{Src: traffic.AnyAddress(), Dst: in.Dst, Service: svc}
	for _, r := range d.fw.Rules() {
		if r.Ignored() {
			continue
		}
		for _, p := range boundaryPackets(r, zones) {
			if blocked.Src.Contains(p.Src) && blocked.Dst.Contains(p.Dst) && blocked.Service.ContainsSet(p.Service()) {
				continue
			}
			before, now := oracle.Decide(d.fw, p, at), oracle.Decide(after, p, at)
			if before.Action() != now.Action() || before.Settled() != now.Settled() {
				failures = append(failures, fmt.Sprintf("%v changed from %s to %s", p, before.Action(), now.Action()))
			}
		}
	}
	script, err := d.render(bp.Plan)
	if err != nil {
		return []string{err.Error()}
	}
	back, err := d.readback(script.Commands)
	if err != nil {
		return []string{err.Error()}
	}
	if err := checkReviewedBlock(d.fw, pl, bp.Plan, back); err != nil {
		failures = append(failures, fmt.Sprintf("reviewed block/readback: %v", err))
	}
	if same, err := sameObjects(back, predicted); err != nil || !same {
		failures = append(failures, fmt.Sprintf("readback differs from the prediction (%v)", err))
	}
	return failures
}

// checkReviewedBlock checks the imported artifact against the vendor parser's
// readback of the executed commands, including configuration object identity.
func checkReviewedBlock(fw *firemon.Firewall, pl platform.Platform, p *design.Plan, observed *firemon.Config) error {
	target := netdevice.Device{Mgmt: netip.MustParseAddr("192.0.2.1"), Platform: fw.Vendor().PlatformKey()}
	env, err := planfile.Seal(fw, pl, p, target, change.Meta{Created: at}, false)
	if err != nil {
		return err
	}
	body, err := json.Marshal(env)
	if err != nil {
		return err
	}
	doc, err := planfile.Decode(body)
	if err != nil {
		return err
	}
	replayed, _, err := doc.Replay(fw, pl, at)
	if err != nil {
		return err
	}
	back, err := firemon.Compile(observed)
	if err != nil {
		return err
	}
	return replayed.VerifyResult(back, at)
}

func TestBlockLoop_Fixtures(t *testing.T) {
	t.Parallel()
	for _, path := range []string{
		filepath.Join("..", "..", "vendors", "hillstone", "testdata", "basic.conf"),
		filepath.Join("..", "..", "vendors", "paloalto", "testdata", "basic.conf"),
	} {
		d, ok := loadDevice(t, path)
		if !ok {
			t.Fatal("fixture not recognised")
		}
		for _, f := range blockLoop(d, netip.MustParseAddr("172.16.0.10"), 443) {
			t.Error(f)
		}
	}
}

// TestBlockLoop_Corpus blocks a host and port on every configuration of
// the private corpus; it prints counts only (TST-3).
func TestBlockLoop_Corpus(t *testing.T) {
	t.Parallel()
	checkCorpus(t, func(d device, _ corpusCounts) bool {
		return len(blockLoop(d, netip.MustParseAddr("203.0.113.66"), 445)) == 0
	})
}
