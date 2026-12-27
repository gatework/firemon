package cli

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/store/disk"

	"github.com/gatework/firemon/adapter/aliyun"
	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/firemon/internal/workflow"
	cloud "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

func (o *options) cloudInput() bool { return o.cloudTarget != "" || o.cloudSnapshot != "" }

func stringFlag(cmd *cobra.Command, name string) string {
	v, _ := cmd.Flags().GetString(name)
	return v
}

func cloudArtifactCommand(cmd *cobra.Command) bool {
	return (cmd.CommandPath() == "firemon order verify" && strings.HasSuffix(cmd.Flags().Arg(0), ".cloudplan")) || strings.HasSuffix(stringFlag(cmd, "plan-file"), ".cloudplan") || cmd.Flags().Changed("rollback-of") || cmd.Flags().Changed("script")
}

func (o *options) changeJournal(cmd *cobra.Command) string {
	if layout := o.deps.layout(); layout.Managed() {
		return layout.Paths(o.environmentName).Changes()
	}
	// Only the explicit flag is an unversioned user root. Both the
	// environment tool directory and indexed absolute paths are resolved.
	return cmp.Or(o.journals.Root(), nboot.VersionedDir(stringFlag(cmd, "journal")), filepath.Join(o.toolDir, "deploy"))
}

func (o *options) bindCloudCommands(root *cobra.Command) {
	o.bindCloudCache(root)
	for _, path := range []string{"collect", "search", "block", "nat", "parse", "audit", "converge", "hits collect", "change"} {
		cmd, _, _ := root.Find(strings.Fields(path))
		if cmd.Flag("journal") == nil {
			cmd.Flags().String("journal", "", "旧版参数，改用 --environment 选择执行环境")
		}
		cmd.Flags().StringVar(&o.cloudTarget, "cloud-target", "", "拓扑中阿里云策略表的 `ID`，按账号、地域、边界和方向核查")
		cmd.Flags().StringVar(&o.cloudSnapshot, "cloud-snapshot", "", "固定的阿里云策略表观测`文件`（collect --snapshot-out 导出）")
		if cmd.Flag("topology") == nil {
			cmd.Flags().StringVar(&o.inventoryFile, "topology", "", "包含 cloud_targets 的防火墙拓扑 YAML")
		}
	}
	search, _, _ := root.Find([]string{"search"})
	search.Long += "\n\n阿里云查询使用 --cloud-target 选择拓扑中的策略表，或用 --cloud-snapshot 核对固定观测。默认显示处置结论、命中策略原文和已验证的 .fw 变更及回退脚本。用 --no-design 或 --at 查看逐对判定，用 -v 展开引用对象，-vv 补充云端 API 观测证据。需要显式放通规则时加 --require-explicit。"
	search.Example += "\n  firemon search --no-design --cloud-snapshot internet-in.json --src 192.0.2.45 --dst 203.0.113.80 --service tcp/443"
	search.Flags().Bool("require-explicit", false, "阿里云边界默认放通时仍要求显式策略")
	collect, _, _ := root.Find([]string{"collect"})
	collect.Example += "\n  firemon collect --topology fleet.yaml --cloud-target internet-in --snapshot-out internet-in.json"
	collect.Flags().String("snapshot-out", "", "另存完整的云配置观测 JSON，供 --cloud-snapshot 核对")
	plan, _, _ := root.Find([]string{"change"})
	plan.Example += "\n  firemon change --plan --plan-file plans/original.cloudplan --script revised.fw --offline"
	plan.Flags().Bool("require-explicit", false, "为默认放通的云边界设计显式策略")
	plan.Flags().String("script", "", "重放经人工编辑的云策略 .fw 脚本，重新校验原工单范围")
	plan.Flags().String("rollback-of", "", "根据云端实际执行回执编制反向方案（原方案摘要）")
}

// cloudFlags rejects a physical-only option before consulting a cloud endpoint.
func cloudFlags(cmd *cobra.Command, allowed ...string) error {
	common := []string{"cloud-target", "cloud-snapshot", "topology", "environment", "journal", "snapshot", "offline", "live", "settings", "no-settings", "format", "json"}
	var wrong []string
	cmd.Flags().Visit(func(f *pflag.Flag) {
		if f.Name != changeAction(cmd) && !slices.Contains(common, f.Name) && !slices.Contains(allowed, f.Name) {
			wrong = append(wrong, "--"+f.Name)
		}
	})
	if len(wrong) > 0 {
		return &usageError{fmt.Errorf("云策略表不支持本次参数 %s", strings.Join(wrong, "、"))}
	}
	return nil
}

func readCloudJSON(ctx context.Context, path string, value any) error {
	body, _, err := disk.ReadFile(ctx, path, 256<<20)
	if err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(value); err != nil {
		return err
	}
	var extra any
	if err := d.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("云配置文件含多余的 JSON 内容")
	}
	return nil
}

func (o *options) lookupCloudTarget(ctx context.Context) (cloud.Target, error) {
	if o.inventoryFile == "" {
		return cloud.Target{}, &usageError{errors.New("--cloud-target 需要 --topology 或设置中的拓扑文件")}
	}
	inv := o.topology
	if inv == nil {
		var err error
		inv, err = yamlfile.Load(ctx, o.inventoryFile)
		if err != nil {
			return cloud.Target{}, &usageError{err}
		}
		o.topology = inv
	}
	for _, t := range inv.CloudTargets {
		if t.ID == o.cloudTarget {
			return t, nil
		}
	}
	return cloud.Target{}, &usageError{fmt.Errorf("拓扑中没有云策略表 %q", o.cloudTarget)}
}

// cloudRead deliberately selects a fixed file, a cached observation or a fresh
// control-plane read. A failed online read cannot establish an ACL verdict.
func (o *options) cloudRead(cmd *cobra.Command) (cloud.Snapshot, error) {
	if o.discoveredCloud != nil {
		return *o.discoveredCloud, nil
	}
	var s cloud.Snapshot
	ctx := cmd.Context()
	if o.cloudSnapshot != "" {
		if o.read.Live || o.snapshotID != "" || cmd.CommandPath() == "firemon collect" {
			return s, &usageError{errors.New("固定云快照与在线采集冲突")}
		}
		if err := readCloudJSON(ctx, o.cloudSnapshot, &s); err != nil {
			return s, &usageError{err}
		}
		if s.ObservedAt.IsZero() {
			return s, &usageError{errors.New("固定云快照缺少观测时刻")}
		}
		if err := s.Target.Validate(); err != nil {
			return s, &usageError{err}
		}
		if o.cloudTarget != "" {
			t, err := o.lookupCloudTarget(cmd.Context())
			if err != nil {
				return s, err
			}
			if t != s.Target {
				return s, &usageError{errors.New("固定云快照与所选策略表身份不一致")}
			}
		} else if cmd.Flags().Changed("topology") {
			return s, &usageError{errors.New("同时使用拓扑与固定云快照时请指定 --cloud-target 核对目标")}
		}
		return s, nil
	}
	t, err := o.lookupCloudTarget(cmd.Context())
	if err != nil {
		return s, err
	}
	if o.snapshotID != "" {
		if o.read.Live {
			return s, &usageError{errors.New("固定云观测与 --live 冲突")}
		}
		return workflow.LoadFixedCloudSnapshot(ctx, o.changeJournal(cmd), t, o.snapshotID)
	}
	if err := workflow.CheckCloudHistory(ctx, o.journals, t); err != nil {
		return s, err
	}
	if o.read.Offline {
		if cmd.CommandPath() == "firemon collect" {
			return s, &usageError{errors.New("collect 需要在线读取云端配置")}
		}
		return workflow.LoadCloudSnapshot(ctx, o.changeJournal(cmd), t)
	}
	if err := o.bindJournal(cmd); err != nil {
		return s, err
	}
	api, err := o.openCloud(t.Region)
	if err != nil {
		return s, err
	}
	return workflow.CollectCloudSnapshot(ctx, o.changeJournal(cmd), t, api.Collect)
}

func writeCloudJSON(ctx context.Context, path string, value any) error {
	body, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	return writeCloudFile(ctx, path, append(body, '\n'))
}

func writeCloudFile(ctx context.Context, path string, body []byte) error {
	_, err := disk.WriteFile(ctx, path, body)
	return err
}

func (o *options) openCloud(region string) (workflow.CloudAPI, error) {
	if o.deps.CloudClient != nil {
		return o.deps.CloudClient(region)
	}
	return aliyun.New(region)
}

func (o *options) localCloudDefaults(cmd *cobra.Command, path string, settings yamlfile.Settings, getenv func(string) string) (bool, error) {
	if o.cloudInput() || cloudArtifactCommand(cmd) {
		return true, o.applyFileDefaults(cmd, path, settings, getenv)
	}
	if cmd.Name() != "search" {
		return false, nil
	}
	if err := o.applyFileDefaults(cmd, path, settings, getenv); err != nil {
		return false, err
	}
	if o.inventoryFile == "" {
		return false, nil
	}
	inv, err := yamlfile.Load(cmd.Context(), o.inventoryFile)
	if err != nil {
		return false, &usageError{err}
	}
	o.topology = inv
	return len(inv.CloudTargets) > 0 && len(inv.Firewalls) == 0, nil
}
