package cli

import (
	"errors"
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/device"
)

func newCollectCmd(o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use: "collect [--select 设备]", Short: "通过 SSH 采集防火墙当前运行配置", Args: usageArgs(cobra.NoArgs),
		Long: "每次都登录所选防火墙，读取并保存运行配置，供 search 核查策略。\n" +
			"firemon.yml 内嵌 firewalls 时，只采集其中登记的成员；其余情况按设备环境选择支持的防火墙。\n" +
			"用 --select 限定设备，-p 指定同时登录的设备数。采集结束后显示本次快照目录。采集云策略表时用 --cloud-target。\n\n" +
			"配置环境示例（mgmt 为管理地址，platform 可填 palo_alto 或 hillstone）\n" +
			"~/.gatework/environments/lab/config/environment.yml\n  inventory: inventory.yml\n" +
			"~/.gatework/environments/lab/config/inventory.yml\n  devices:\n    - {id: edge-a, mgmt: 192.0.2.10, platform: palo_alto}",
		Example: "  firemon collect\n  firemon collect -p 2\n  firemon collect --select 192.0.2.10",
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.cloudInput() && o.deviceDNS {
				return &usageError{errors.New("--device-dns 只适用于物理防火墙")}
			}
			if o.cloudInput() {
				return o.cloudCollect(cmd)
			}
			return o.collectFirewalls(cmd)
		},
	}
	cmd.Flags().BoolVar(&o.deviceDNS, "device-dns", false, "同一会话只读采集设备 FQDN 缓存，并写入本次配置快照")
	cmd.Flags().IntVarP(&o.collectParallel, "parallel", "p", batch.DefaultWorkers, "最多同时登录的设备数")
	cmd.Flags().StringVarP(&o.collectDir, "output", "o", "", "显式导出采集批次（默认归入当前环境的 data/collections/firemon/batches）")
	o.read.Bind(cmd)
	return cmd
}

// Per-device failures have already been reported with their device and cause.
var errCollectIncomplete = errors.New("部分设备未完成采集")

func (o *options) collectFirewalls(cmd *cobra.Command) error {
	configs, targets, err := o.openFirewallFleet(cmd.Context(), o.inlineTopology || o.topologyProfile != nil || cmd.Flags().Changed("topology"), false)
	if err != nil {
		return err
	}
	devices := make([]device.Device, len(targets))
	for i, t := range targets {
		devices[i] = t.device
	}
	return o.collectBatch(cmd, configs, devices)
}

// validateCollectEnvironment checks physical collection before credentials or the cache are opened.
func (o *options) validateCollectEnvironment(cmd *cobra.Command, configDir string) error {
	profile := o.fleetProfile()
	switch {
	case cmd.Flags().Changed("snapshot-out"):
		return &usageError{errors.New("--snapshot-out 需要选择云策略表")}
	case o.read.Offline:
		return &usageError{errors.New("采集设备配置需要联机读取，请移除 --offline。已有配置备份可用 firemon cache import 导入")}
	case o.collectParallel < 1 || o.collectParallel > batch.MaxWorkers:
		return &usageError{fmt.Errorf("--parallel 需要在 1 至 %d 之间", batch.MaxWorkers)}
	case o.collectDir == "":
		return &usageError{errors.New("--output 需要快照根目录")}
	case profile == nil:
		if o.deps.layout().Managed() {
			return &usageError{fmt.Errorf("未找到采集目标。请在 %s 中设置 inventory", filepath.Join(configDir, "environment.yml"))}
		}
		path := filepath.Join(configDir, "environments", "lab.yml")
		return &usageError{fmt.Errorf("未找到采集目标。请在环境文件 %s 设置 inventory 后重新运行 firemon collect", path)}
	case profile.Inventory == "":
		return &usageError{fmt.Errorf("设备环境 %s 缺少 inventory，请填写设备清单文件路径", profile.Path)}
	}
	return nil
}
