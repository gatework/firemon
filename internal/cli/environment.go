package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/netops/cache"
	ncli "github.com/gatework/netops/cli"
	"github.com/gatework/netops/cli/cachecmd"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/store/archive"

	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
)

func newCacheCmd(o *options) *cobra.Command {
	parent := cachecmd.Command(func(cmd *cobra.Command) (cachecmd.Scope, error) {
		if o.profile == nil {
			return cachecmd.Scope{}, &usageError{errors.New("请使用 --environment 指定设备环境")}
		}
		sel, filter, err := o.firewallSelection()
		if err != nil {
			return cachecmd.Scope{}, err
		}
		return cachecmd.Open(cmd.Context(), *o.profile, sel, filter.Match)
	})
	for _, cmd := range parent.Commands() {
		cmd.Args = usageArgs(cmd.Args)
		if cmd.Name() == "import" {
			cmd.Use = "import 目录"
			cmd.Long = "将配置备份或设备命令回显导入所选环境的本地缓存。按清单中的设备身份核对来源，使用 --dry-run 检查将更新的成员。"
			cmd.Example = "  firemon cache import ./backups --environment lab --select site=dc1 --dry-run"
		} else {
			cmd.Long = "查看清单中所选物理成员的配置版本、运行回显覆盖及最近一次采集结果。"
			cmd.Example = "  firemon cache status --environment lab --select id=edge-a"
		}
	}
	return parent
}

func (o *options) firewallSelection() (device.Selector, netconnector.FirewallFilter, error) {
	var f netconnector.FirewallFilter
	sel, err := device.ParseSelection(o.read.Select, nil)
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

	Device           string       `json:"device"`
	Environment      string       `json:"environment,omitempty"`
	Source           cache.Source `json:"source"`
	ModelFingerprint string       `json:"model_fingerprint,omitempty"`
	Failure          failure.Code `json:"failure,omitempty"`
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
	p, err = o.platform(ctx)
	if err != nil {
		return empty, p, err
	}
	mode := o.read.Mode()
	if o.forceCollect {
		mode = cache.ModeLive
	}
	obs, err := configs.Read(ctx, found, mode)
	row := &readEvidence{Observation: obs, Environment: o.profile.Name, Device: found.ID, Failure: failure.Primary(errors.Join(err, obs.RefreshError))}
	row.Text = ""
	row.Source = cache.SourceUnavailable
	if obs.Receipt != nil {
		row.Source = obs.Receipt.Source
	}
	if err != nil && row.Receipt == nil {
		row.Receipt = &cache.Receipt{Device: found, Source: cache.SourceUnavailable, Failure: row.Failure, Dimensions: []cache.DimensionReceipt{{Dimension: "configuration", Status: evidence.StatusFailed, Source: cache.SourceUnavailable}}}
	}
	if err != nil && obs.Text == "" {
		return empty, p, &evidenceReadError{err, row}
	}
	o.readErr = err
	if obs.RefreshError != nil && row.Source == cache.SourceFallback {
		fmt.Fprintf(o.deps.Stderr, "设备 %s 刷新失败（%s），使用 %s 的缓存\n", found.Label(), row.Failure, obs.RecordedAt)
	} else if obs.RefreshError != nil && err == nil {
		fmt.Fprintf(o.deps.Stderr, "设备 %s 已取得配置，本次采集部分失败（%s）\n", found.Label(), row.Failure)
	}
	o.evidence = row
	return o.parseObservation(ctx, p, obs, row)
}

func (o *options) parseObservation(ctx context.Context, p bootstrap.Platform, obs archive.Observation, row *readEvidence) (workflow.Loaded, bootstrap.Platform, error) {
	var err error
	observedVendor, zone := bootstrap.IdentifyConfig(obs.Text)
	if observedVendor.Valid() && observedVendor != p.Vendor {
		row.Failure = failure.CodeInvalid
		return workflow.Loaded{}, p, &evidenceReadError{fmt.Errorf("设备清单厂商 %s 与读取的配置 %s 不一致", p.Vendor, observedVendor), row}
	}
	if o.timezoneDefault && zone != "" {
		p, err = platformFor(p.Vendor, zone, p.Services)
		if err != nil {
			row.Failure = failure.CodeInvalid
			return workflow.Loaded{}, p, &evidenceReadError{err, row}
		}
	}
	src := workflow.Source{Platform: p, Host: o.device.host, Now: func() time.Time { return obs.RecordedAt }}
	loaded, err := src.Parse(ctx, obs.Text)
	if err != nil {
		row.Failure = failure.CodeInvalid
		return workflow.Loaded{}, p, &evidenceReadError{err, row}
	}
	row.ModelFingerprint = loaded.Firewall.Fingerprint()
	if obs.Cached {
		loaded.Evidence.Source = "archive"
	}
	return loaded, p, nil
}

func (o *options) writeReadResult(cmd *cobra.Command, v any) error {
	if o.evidence == nil {
		return writeJSON(cmd.OutOrStdout(), v)
	}
	return ncli.WriteCommandResult(cmd, v, o.evidence)
}

// evidenceReadError retains acquisition evidence even when there is no query result.
type evidenceReadError struct {
	cause     error
	freshness any
}

func (e *evidenceReadError) Error() string { return e.cause.Error() }
func (e *evidenceReadError) Unwrap() error { return e.cause }
