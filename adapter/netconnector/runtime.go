package netconnector

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	ncboot "github.com/gatework/net-connector/bootstrap"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store/snapshot"
)

// CounterFreshness distinguishes the selected observation from the latest
// device attempt, which may have collected a different command.
type CounterFreshness struct {
	cache.Freshness
	LastAttempt time.Time    `json:"last_attempt,omitzero"`
	LastSuccess time.Time    `json:"last_success,omitzero"`
	LastFailure failure.Code `json:"last_failure,omitempty"`
}

// ReadCounterOutput selects the requested observation from the environment's
// runtime evidence. A device error can accompany an output and its receipt.
func ReadCounterOutput(ctx context.Context, env nboot.Env, profile nboot.Environment, inv *device.Inventory, d device.Device, mode cache.Mode, command string) (capture.Output, cache.Freshness, error) {
	output, f, err := ReadCounterEvidence(ctx, env, profile, inv, d, mode, command)
	return output, f.Freshness, err
}

// ReadCounterEvidence returns the command outcome and the stored device history.
// Credentials are read only when collection is required.
func ReadCounterEvidence(ctx context.Context, env nboot.Env, profile nboot.Environment, inv *device.Inventory, d device.Device, mode cache.Mode, command string) (capture.Output, CounterFreshness, error) {
	const dim evidence.Dimension = "policy_hits"
	fleet := snapshot.NewFleet(profile.CacheDir, inv)
	req := ops.RefreshRequest{Devices: []device.Device{d}, Dimensions: []evidence.Dimension{dim}, Probes: ops.ProbeTable{dim: command}, Snapshots: fleet, Policy: cache.Policy{Mode: mode, DefaultTTL: profile.RuntimeTTL}}
	if mode != cache.ModeLive {
		out, err := ops.Refresh(ctx, req)
		if err != nil || mode != cache.ModeAuto || len(out.Freshness) == 0 || len(out.Freshness[0].Stale) == 0 {
			return counterEvidence(ctx, req, command, out, err)
		}
	}
	dialer, err := ncboot.FromEnvironment(ctx, env, profile)
	if err != nil {
		return capture.Output{}, CounterFreshness{}, err
	}
	session := &counterCollection{Fleet: fleet, Dialer: dialer.Port()}
	req.Snapshots, req.Dialer = session, session
	out, err := ops.Refresh(ctx, req)
	return counterEvidence(ctx, req, command, out, err)
}

// counterCollection handles exactly one device in a refresh. The original
// responses remain available to the caller, including a command that answered
// before the session failed. Its stored copy cannot replace confirmed counters.
type counterCollection struct {
	*snapshot.Fleet
	ops.Dialer
	terminal failure.Code
}

func (c *counterCollection) Open(ctx context.Context, d device.Device, run func(context.Context, ops.Session) error) (opErr, closeErr error) {
	opErr, closeErr = c.Dialer.Open(ctx, d, run)
	c.terminal = failure.Primary(errors.Join(opErr, closeErr))
	return opErr, closeErr
}

func (c *counterCollection) Merge(ctx context.Context, fresh capture.Capture) (capture.Capture, error) {
	if c.terminal != failure.CodeUnset {
		fresh.Outputs = slices.Clone(fresh.Outputs)
		for i := range fresh.Outputs {
			fresh.Outputs[i].Failure = cmp.Or(fresh.Outputs[i].Failure, c.terminal)
		}
	}
	return c.Fleet.Merge(ctx, fresh)
}

func counterEvidence(ctx context.Context, req ops.RefreshRequest, command string, out ops.Refreshed, runErr error) (capture.Output, CounterFreshness, error) {
	if len(out.Freshness) == 0 {
		if runErr == nil {
			runErr = failure.New(failure.CodeIncomplete, "命中计数缺少设备回执")
		}
		return capture.Output{}, CounterFreshness{}, runErr
	}
	f := CounterFreshness{Freshness: out.Freshness[0]}
	var output capture.Output
	if len(out.Captures) > 0 {
		output, _ = out.Captures[0].Output(command)
	}
	history, ok, err := req.Snapshots.Status(ctx, f.Device.Mgmt)
	if ok {
		f.LastAttempt, f.LastSuccess, f.LastFailure = history.LastAttempt, history.LastSuccess, history.Failure
		// Older writers may have kept a successful command without recording a
		// later session failure in its sidecar. Match the actual observation.
		if req.Policy.Mode != cache.ModeLive && failedObservation(history, output) {
			f.Failure = cmp.Or(f.Failure, history.Failure)
		}
	}
	runErr = errors.Join(runErr, err)
	code := cmp.Or(f.Failure, output.Failure, failure.Primary(runErr))
	if output.Command == "" || output.RecordedAt.IsZero() {
		code = cmp.Or(code, failure.CodeIncomplete)
	}
	if code != failure.CodeUnset {
		f.Failure = code
		if f.Receipt != nil {
			f.Receipt.Failure = cmp.Or(f.Receipt.Failure, code)
		}
		if runErr == nil {
			runErr = failure.New(code, fmt.Sprintf("设备 %s 命中计数", f.Device.Label()))
		}
	}
	return output, f, runErr
}

func failedObservation(status cache.Status, output capture.Output) bool {
	if !status.Failed() || status.Receipt == nil || output.Command == "" || output.RecordedAt.IsZero() {
		return false
	}
	var matched, failureElsewhere bool
	for _, dim := range status.Receipt.Dimensions {
		for _, cmd := range dim.Commands {
			if cmd.Command == output.Command && cmd.ObservedAt.Equal(output.RecordedAt) {
				if cmd.Failure != failure.CodeUnset {
					return true
				}
				matched = true
			} else if cmd.Failure == status.Failure {
				failureElsewhere = true
			}
		}
	}
	return matched && !failureElsewhere
}
