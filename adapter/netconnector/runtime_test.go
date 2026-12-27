package netconnector

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/snapshot"
)

func TestCompleteCounterSurvivesFailedSession(t *testing.T) {
	t.Parallel()
	const cmd = "show policy"
	output := capture.Output{Command: cmd, Raw: "rule id 1 hit count 2", RecordedAt: time.Now()}
	seen := []capture.Capture{{Outputs: []capture.Output{output}}}
	f := cache.Freshness{Failure: failure.CodeClosed, Receipt: &cache.Receipt{Source: cache.SourceCollected,
		Dimensions: []cache.DimensionReceipt{{Dimension: "policy_hits", Status: evidence.StatusComplete}}}}
	closed := failure.New(failure.CodeClosed, "close")
	for _, err := range []error{nil, closed} {
		got, receipt, readErr := chosenCounter(device.Device{}, cmd, seen, f, err)
		if got.Raw != output.Raw || receipt.Receipt != f.Receipt || failure.Primary(readErr) != failure.CodeClosed || (err != nil && !errors.Is(readErr, err)) {
			t.Fatalf("complete observation lost: %+v %+v %v", got, receipt, readErr)
		}
	}
	f.Receipt.Dimensions[0].Status = evidence.StatusPartial
	got, _, err := chosenCounter(device.Device{}, cmd, seen, f, closed)
	if got.Command != "" || !errors.Is(err, closed) {
		t.Fatalf("partial observation accepted: %+v %v", got, err)
	}
}

func TestFailedSessionDoesNotReplaceConfirmedCounters(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "edge", Platform: "hillstone", Mgmt: netip.MustParseAddr("192.0.2.1")}
	inv, report := device.New([]device.Device{d})
	if report.Accepted != 1 {
		t.Fatal(report)
	}
	fleet := snapshot.NewFleet(t.TempDir(), inv)
	ctx := t.Context()
	at := time.Now().UTC()
	old := capture.Output{Command: "show policy", Raw: "rule id 1 hit count 2", RecordedAt: at}
	if err := fleet.MergeCommands(ctx, capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{old}}); err != nil {
		t.Fatal(err)
	}
	live := capture.Output{Command: old.Command, Raw: "rule id 1 hit count 0", RecordedAt: at.Add(time.Minute)}
	original := capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{live}}
	collection := &counterCollection{Fleet: fleet, terminal: failure.CodeClosed}
	if err := collection.MergeCommands(ctx, original); err != nil {
		t.Fatal(err)
	}
	if original.Outputs[0] != live {
		t.Fatalf("live observation mutated: %+v", original.Outputs[0])
	}
	cached, ok, err := fleet.LoadCommands(ctx, d.Mgmt, []string{old.Command})
	if err != nil || !ok || len(cached.Outputs) != 1 || cached.Outputs[0].Raw != old.Raw || !cached.Outputs[0].RecordedAt.Equal(old.RecordedAt) || !cached.Outputs[0].OK() {
		t.Fatalf("confirmed observation replaced: %+v, %v", cached, err)
	}
}
