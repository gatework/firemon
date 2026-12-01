package cli

import (
	"context"
	"fmt"
	"net/netip"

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
		sel, err := device.ParseSelector(o.read.Select...)
		if err != nil {
			return cachecmd.Scope{}, &usageError{err}
		}
		var host netip.Addr
		if o.device.host != "" {
			host, err = netip.ParseAddr(o.device.host)
			if err != nil {
				return cachecmd.Scope{}, &usageError{err}
			}
		}
		selectedVendor := ""
		if o.vendor != "" {
			v, err := vendor("--vendor", o.vendor)
			if err != nil {
				return cachecmd.Scope{}, err
			}
			selectedVendor = v.String()
		}
		return cachecmd.Open(cmd.Context(), *o.profile, sel, func(d device.Device) bool {
			v, ok := netconnector.FirewallVendor(d.Platform)
			return ok && (selectedVendor == "" || v.String() == selectedVendor) && (!host.IsValid() || host.Unmap() == d.Mgmt)
		})
	})
	parent.PersistentFlags().StringVar(&o.read.Environment, "environment", "", "设备清单与缓存所属环境")
	parent.PersistentFlags().StringArrayVar(&o.read.Select, "select", nil, "设备选择器，可重复")
	return parent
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
	mode := o.read.Mode()
	if o.forceCollect {
		mode = cache.ModeLive
	}
	obs, err := configs.Read(ctx, found, mode)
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
	loaded, err := workflow.LoadText(p, obs.Text)
	return loaded, p, err
}

func (o *options) writeReadResult(cmd *cobra.Command, v any) error {
	if o.evidence == nil {
		return writeJSON(cmd, v)
	}
	return ncli.WriteCommandResult(cmd, v, o.evidence)
}
