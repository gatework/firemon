package netconnector

import (
	"errors"
	"testing"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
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
