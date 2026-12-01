package netconnector

import (
	"context"
	"fmt"

	ncboot "github.com/gatework/net-connector/bootstrap"
	nboot "github.com/gatework/netops/bootstrap"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/capture"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/ops"
	"github.com/gatework/netops/store/snapshot"
)

// ReadCounterOutput selects the requested observation from the environment's
// runtime evidence. Credentials are read only when collection is required.
func ReadCounterOutput(ctx context.Context, env nboot.Env, profile nboot.Environment, inv *device.Inventory, d device.Device, mode cache.Mode, command string) (capture.Output, cache.Freshness, error) {
	const dim evidence.Dimension = "policy_hits"
	req := ops.RefreshRequest{Devices: []device.Device{d}, Dimensions: []evidence.Dimension{dim}, Probes: ops.ProbeTable{dim: command}, Snapshots: snapshot.NewFleet(profile.CacheDir, inv), Policy: cache.Policy{Mode: mode, DefaultTTL: profile.RuntimeTTL}}
	var out ops.Refreshed
	var err error
	if mode != cache.ModeLive {
		out, err = ops.Refresh(ctx, req)
		if err != nil {
			return capture.Output{}, cache.Freshness{}, err
		}
	}
	if mode == cache.ModeLive || mode == cache.ModeAuto && len(out.Freshness[0].Stale) > 0 {
		dialer, err := ncboot.FromEnvironment(ctx, env, profile)
		if err != nil {
			return capture.Output{}, cache.Freshness{}, err
		}
		req.Dialer = dialer.Port()
		out, err = ops.Refresh(ctx, req)
		if err != nil {
			return capture.Output{}, cache.Freshness{}, err
		}
	}
	f := out.Freshness[0]
	if len(out.Captures) > 0 {
		if o, ok := out.Captures[0].Answer(command); ok {
			return o, f, nil
		}
	}
	return capture.Output{}, f, fmt.Errorf("设备 %s 缺少命中计数回显（%s）", d.Label(), f.Failure)
}
