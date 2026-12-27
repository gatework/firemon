package netconnector

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/capture"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/ops"
	"github.com/gatework/netops/v2/store/snapshot"
)

// ReadCounterOutput selects the requested observation from the environment's
// runtime evidence. Credentials are read only when collection is required.
func ReadCounterOutput(ctx context.Context, env nboot.Env, profile nboot.Environment, inv *device.Inventory, d device.Device, mode cache.Mode, command string) (capture.Output, cache.Freshness, error) {
	if _, ok := FirewallVendor(d.Platform); !ok {
		return capture.Output{}, cache.Freshness{}, ErrUnsupportedVendor
	}
	const dim evidence.Dimension = "policy_hits"
	fleet := snapshot.NewFleet(profile.CacheDir, inv)
	req := ops.RefreshRequest{
		Devices: []device.Device{d}, Dimensions: []evidence.Dimension{dim},
		Probes: ops.ProbeTable{dim: command}, Snapshots: fleet,
		Policy: cache.Policy{Mode: mode, DefaultTTL: profile.RuntimeTTL},
	}
	if mode != cache.ModeOffline {
		// A complete answer may precede a failed session close. Preserve the
		// answer in the receipt but never replace a confirmed cached observation.
		run := &counterCollection{Fleet: fleet, Dialer: environmentPort(env, profile)}
		req.Dialer, req.Snapshots = run, run
	}
	out, err := ops.Refresh(ctx, req)
	var f cache.Freshness
	if len(out.Freshness) > 0 {
		f = out.Freshness[0]
	} else {
		receipt := ops.Receipt(d, req.Probes, req.Dimensions, capture.Capture{}, cache.SourceUnavailable, err)
		f = cache.Freshness{Device: d, Receipt: &receipt, Failure: receipt.Failure}
	}
	if ctx.Err() != nil {
		return capture.Output{}, f, errors.Join(ctx.Err(), err)
	}
	return chosenCounter(d, command, out.Captures, f, err)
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

func (c *counterCollection) MergeCommands(ctx context.Context, fresh capture.Capture) error {
	if c.terminal != failure.CodeUnset {
		fresh.Outputs = slices.Clone(fresh.Outputs)
		for i := range fresh.Outputs {
			fresh.Outputs[i].Failure = cmp.Or(fresh.Outputs[i].Failure, c.terminal)
		}
	}
	return c.Fleet.MergeCommands(ctx, fresh)
}

// A failed session close or storage operation may accompany a complete counter.
func chosenCounter(d device.Device, command string, captures []capture.Capture, f cache.Freshness, err error) (capture.Output, cache.Freshness, error) {
	if f.Receipt != nil && len(f.Receipt.Dimensions) == 1 && f.Receipt.Dimensions[0].Status == evidence.StatusComplete && len(captures) == 1 {
		if o, ok := captures[0].Answer(command); ok && !o.RecordedAt.IsZero() {
			if err == nil && f.Receipt.Source == cache.SourceCollected && f.Failure != failure.CodeUnset {
				err = failure.New(f.Failure, "policy hit collection")
			}
			return o, f, err
		}
	}
	if f.Failure == failure.CodeUnset {
		f.Failure = failure.CodeIncomplete
		if f.Receipt != nil {
			f.Receipt.Failure = f.Failure
		}
	}
	return capture.Output{}, f, errors.Join(err, failure.New(f.Failure, fmt.Sprintf("设备 %s 缺少完整命中计数回显", d.Label())))
}
