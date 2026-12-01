package cli

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/netops/cache"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/store/archive"

	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
)

type readEvidence struct {
	archive.Observation
	Device      string       `json:"device"`
	Environment string       `json:"environment"`
	Failure     failure.Code `json:"failure,omitempty"`
}

func (o *options) loadEnvironment(ctx context.Context) (workflow.Loaded, bootstrap.Platform, error) {
	var empty workflow.Loaded
	var p bootstrap.Platform
	env := gatework(o.deps.Getenv)
	env.Environ = o.deps.Environ
	configs, err := netconnector.OpenConfigurations(ctx, env, *o.profile)
	if err != nil {
		return empty, p, err
	}
	sel, err := device.ParseSelector(o.read.Select...)
	if err != nil {
		return empty, p, &usageError{err}
	}
	var host netip.Addr
	if o.device.host != "" {
		host, err = netip.ParseAddr(o.device.host)
		if err != nil {
			return empty, p, &usageError{err}
		}
	}
	found, selectedVendor, err := netconnector.SelectFirewall(configs.Inventory, sel, host)
	if err != nil {
		return empty, p, &usageError{err}
	}
	if o.vendor != "" {
		v, err := vendor("--vendor", o.vendor)
		if err != nil {
			return empty, p, err
		}
		if v != selectedVendor {
			return empty, p, &usageError{fmt.Errorf("--vendor 与设备平台不一致")}
		}
	}
	o.vendor = selectedVendor.String()
	o.device.host = found.Mgmt.String()
	p, err = o.platform()
	if err != nil {
		return empty, p, err
	}
	mode := cache.ModeOffline
	if o.forceCollect || o.read.Live {
		mode = cache.ModeLive
	}
	obs, err := netconnector.ReadConfiguration(ctx, configs, env, *o.profile, found, mode)
	if err != nil {
		return empty, p, err
	}
	row := &readEvidence{Observation: obs, Device: found.ID, Environment: o.profile.Name}
	row.Text = ""
	if obs.RefreshError != nil {
		row.Failure = failure.Primary(obs.RefreshError)
		fmt.Fprintf(o.deps.Stderr, "设备 %s 刷新失败（%s），使用 %s 的缓存\n", found.Label(), row.Failure, obs.RecordedAt)
	}
	o.evidence = row
	src := workflow.Source{Platform: p, Host: found.Mgmt.String(), Now: func() time.Time { return obs.RecordedAt }}
	loaded, err := src.Parse(obs.Text)
	if err == nil && obs.Cached {
		loaded.Evidence.Source = "archive"
	}
	return loaded, p, err
}

func (o *options) writeReadResult(cmd *cobra.Command, v any) error {
	if o.evidence == nil {
		return writeJSON(cmd, v)
	}
	return ncli.WriteCommandResult(cmd, v, o.evidence)
}
