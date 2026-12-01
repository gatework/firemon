package netconnector

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store/snapshot"
)

type counterTestDialer struct {
	session  counterTestSession
	closeErr error
}

func (d counterTestDialer) CanConnect(context.Context, device.Device) bool { return true }

func (d counterTestDialer) Open(ctx context.Context, _ device.Device, run func(context.Context, ops.Session) error) (error, error) {
	return run(ctx, d.session), d.closeErr
}

type counterTestSession struct {
	ops.Session
	observed capture.Capture
}

func (s counterTestSession) Collect(context.Context, []string) (capture.Capture, error) {
	return s.observed, nil
}

func TestCounterEvidencePreservesFailedSessions(t *testing.T) {
	t.Parallel()
	d := device.Device{ID: "edge", Platform: "palo_alto", Mgmt: netip.MustParseAddr("192.0.2.10")}
	members, accepted := device.New([]device.Device{d})
	if accepted.Accepted != 1 {
		t.Fatal(accepted)
	}
	const command = "show hits"
	at := time.Now().UTC().Add(-time.Minute)
	for _, tc := range []struct {
		name          string
		commandFailed bool
		previous      bool
	}{{"close after successful answer", false, false}, {"retains prior confirmed counters", false, true}, {"partial command answer", true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fleet := snapshot.NewFleet(t.TempDir(), members)
			o := capture.Output{Command: command, Raw: "web 17 - - - - -", RecordedAt: at}
			if tc.previous {
				old := capture.Output{Command: command, Raw: "web 8 - - - - -", RecordedAt: at.Add(-time.Hour)}
				if _, err := fleet.Merge(t.Context(), capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{old}}); err != nil {
					t.Fatal(err)
				}
			}
			code := failure.CodeClosed
			var closeErr error = failure.New(code, "close")
			if tc.commandFailed {
				code, o.Failure, closeErr = failure.CodeIncomplete, failure.CodeIncomplete, nil
			}
			session := counterTestSession{observed: capture.Capture{Host: d.Mgmt, Outputs: []capture.Output{o}}}
			collection := &counterCollection{Fleet: fleet, Dialer: counterTestDialer{session: session, closeErr: closeErr}}
			req := ops.RefreshRequest{Devices: []device.Device{d}, Dimensions: []evidence.Dimension{"policy_hits"}, Probes: ops.ProbeTable{"policy_hits": command},
				Dialer: collection, Snapshots: collection, Policy: cache.Policy{Mode: cache.ModeLive, DefaultTTL: time.Hour}}
			out, runErr := ops.Refresh(t.Context(), req)
			now, receipt, err := counterEvidence(t.Context(), req, command, out, runErr)
			if err == nil || now != o || receipt.Receipt == nil || receipt.Device.ID != d.ID || receipt.Failure != code || receipt.Receipt.Failure != code ||
				receipt.Receipt.Dimensions[0].Commands[0].Failure != o.Failure || receipt.LastFailure != code || receipt.LastAttempt.IsZero() {
				t.Fatalf("failed live session lost its output or receipt: %+v %+v %v", now, receipt, err)
			}
			// A later unrelated attempt can replace device status. The stored
			// command still distinguishes its original confirmation state.
			unrelated := cache.Status{LastAttempt: at.Add(time.Second), LastSuccess: at.Add(time.Second)}
			if err := fleet.SetStatus(t.Context(), d.Mgmt, unrelated); err != nil {
				t.Fatal(err)
			}
			req.Dialer, req.Snapshots, req.Policy.Mode = nil, fleet, cache.ModeOffline
			out, runErr = ops.Refresh(t.Context(), req)
			cached, cachedReceipt, err := counterEvidence(t.Context(), req, command, out, runErr)
			if tc.previous {
				if err != nil || cached.Raw != "web 8 - - - - -" || cachedReceipt.Failure != "" {
					t.Fatalf("previous confirmed counters lost: %+v %+v %v", cached, cachedReceipt, err)
				}
			} else if err == nil || cached.Raw != o.Raw || cachedReceipt.Failure != code {
				t.Fatalf("uncertain stored counters became successful: %+v %+v %v", cached, cachedReceipt, err)
			}
		})
	}
}
