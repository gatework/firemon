package netconnector

import (
	"context"
	"errors"
	"fmt"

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

// ReadCounterOutput selects the requested observation from the environment's
// runtime evidence. Credentials are read only when collection is required.
func ReadCounterOutput(ctx context.Context, env nboot.Env, profile nboot.Environment, inv *device.Inventory, d device.Device, mode cache.Mode, command string) (capture.Output, cache.Freshness, error) {
	const dim evidence.Dimension = "policy_hits"
	req := ops.RefreshRequest{
		Devices: []device.Device{d}, Dimensions: []evidence.Dimension{dim},
		Probes: ops.ProbeTable{dim: command}, Snapshots: snapshot.NewFleet(profile.CacheDir, inv),
		Policy: cache.Policy{Mode: mode, DefaultTTL: profile.RuntimeTTL},
	}
	if mode != cache.ModeOffline {
		req.Dialer = ncboot.EnvironmentPort(env, profile)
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
