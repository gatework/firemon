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
	"github.com/gatework/netops/cli/cachecmd"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/store/archive"

	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
)

func newCacheCmd(o *options) *cobra.Command {
	parent := cachecmd.Command(func(cmd *cobra.Command) (cachecmd.Scope, error) {
		if o.profile == nil {
			return cachecmd.Scope{}, &usageError{fmt.Errorf("请使用 --environment 指定设备环境")}
		}
		sel, filter, err := o.firewallSelection()
		if err != nil {
			return cachecmd.Scope{}, err
		}
		return cachecmd.Open(cmd.Context(), *o.profile, sel, filter.Match)
	})
	parent.PersistentFlags().StringVar(&o.read.Environment, "environment", "", "设备清单与缓存所属环境")
	parent.PersistentFlags().StringArrayVar(&o.read.Select, "select", nil, "设备选择器，可重复")
	return parent
}

func (o *options) firewallSelection() (device.Selector, netconnector.FirewallFilter, error) {
	var f netconnector.FirewallFilter
	sel, err := device.ParseSelector(o.read.Select...)
	if err != nil {
		return sel, f, &usageError{err}
	}
	if o.device.host != "" {
		f.Host, err = netip.ParseAddr(o.device.host)
		if err != nil {
			return sel, f, &usageError{err}
		}
	}
	if o.vendor != "" {
		f.Vendor, err = vendor("--vendor", o.vendor)
	}
	return sel, f, err
}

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
	sel, filter, err := o.firewallSelection()
	if err != nil {
		return empty, p, err
	}
	found, selectedVendor, err := filter.Select(configs.Inventory, sel)
	if err != nil {
		return empty, p, &usageError{err}
	}
	o.vendor = selectedVendor.String()
	o.device.host = found.Mgmt.String()
	p, err = o.platform()
	if err != nil {
		return empty, p, err
	}
	obs, err := netconnector.ReadConfiguration(ctx, configs, env, *o.profile, found, o.observationMode())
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
	loaded, p, err := o.parseObservation(src, obs.Text)
	if err == nil && obs.Cached {
		loaded.Evidence.Source = "archive"
	}
	return loaded, p, err
}

// observationMode leaves collection to an explicit command or live request.
func (o *options) observationMode() cache.Mode {
	if o.forceCollect || o.read.Live {
		return cache.ModeLive
	}
	return cache.ModeOffline
}

func (o *options) writeReadResult(cmd *cobra.Command, v any) error {
	if o.evidence == nil {
		return writeJSON(cmd, v)
	}
	return ncli.WriteCommandResult(cmd, v, o.evidence)
}
