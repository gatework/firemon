package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/change"
	"github.com/gatework/netops/store/disk"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/planfile"
)

func (o *options) exportPlan(cmd *cobra.Command, dir string, t fleetCluster, plan *design.Plan) (string, error) {
	if err := cmd.Context().Err(); err != nil {
		return "", err
	}
	if dir == "" || !plan.Ready() {
		return "", nil
	}
	if len(t.Devices) == 0 || !t.Devices[0].Evaluated {
		return "", fmt.Errorf("%s 缺少已评估的物理设备", t.Name)
	}
	member := t.Devices[0]
	target, err := netconnector.Target(t.Platform.Vendor, member.Host)
	if err != nil {
		return "", &usageError{fmt.Errorf("%s 缺少有效管理地址，请在设备清单中填写，或为本地配置指定 --host：%w", member.Name, err)}
	}
	target.Name = member.Name
	e, err := planfile.SealContext(cmd.Context(), t.Firewall, t.Platform, plan, target, change.Meta{Created: o.deps.Now().UTC(), Ticket: plan.Intent.Name}, member.HA || len(t.Devices) > 1)
	if err != nil {
		return "", fmt.Errorf("%s 方案导出：%w", member.Name, err)
	}
	b, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return "", err
	}
	if err := cmd.Context().Err(); err != nil {
		return "", err
	}
	if err := disk.PrepareDir(dir); err != nil {
		return "", err
	}
	path := filepath.Join(dir, fileSafe(member.Name)+"-"+string(e.Digest)+".json")
	if _, err := disk.WriteFile(cmd.Context(), path, append(b, '\n')); err != nil {
		return "", err
	}
	cmd.PrintErrln("已导出设备方案", path)
	return path, nil
}

func reviewTarget(inv *inventory.Inventory, platforms map[string]bootstrap.Platform, cluster string) fleetCluster {
	return fleetCluster{Name: cluster, Firewall: inv.Firewall(cluster), Platform: platforms[inv.Primary(cluster)], Devices: inv.Devices(cluster)}
}

// readReview binds the CLI to the envelope before opening a transport.
func (o *options) readReview(cmd *cobra.Command, path string) (*planfile.Document, error) {
	for _, flag := range []string{"src", "dst", "service", "from-zone", "to-zone", "virtual-router", "name", "description", "schedule", "no-log", "nat", "nat-ip", "nat-port", "egress"} {
		if cmd.Flags().Changed(flag) {
			return nil, &usageError{fmt.Errorf("--plan-file 已固定变更范围，不能同时指定 --%s", flag)}
		}
	}
	b, _, err := disk.ReadFile(cmd.Context(), path, 64<<20)
	if err != nil {
		return nil, &usageError{err}
	}
	doc, err := planfile.Decode(b)
	if err != nil {
		return nil, &usageError{fmt.Errorf("方案文件 %s 无法通过校验。请使用 --plan-out 导出的单设备 JSON 方案：%w", path, err)}
	}
	if o.vendor != "" {
		v, err := vendor("--vendor", o.vendor)
		if err != nil || v != doc.Vendor() {
			return nil, &usageError{fmt.Errorf("--vendor 与方案厂商 %s 不一致", doc.Vendor())}
		}
	}
	to := doc.Target()
	if o.device.host == "" {
		o.device.host = to.Mgmt.String()
	}
	target, err := netconnector.Target(doc.Vendor(), o.device.host)
	if err != nil || target.ID != to.ID || target.Mgmt != to.Mgmt || target.Platform != to.Platform {
		return nil, &usageError{fmt.Errorf("方案绑定设备 %s，--host 指向 %s。请核对工单目标或重新导出该设备的方案", to.Label(), o.device.host)}
	}
	o.vendor = doc.Vendor().String()
	return doc, nil
}

func previewReview(cmd *cobra.Command, asJSON bool, verbosity int, d *planfile.Document) error {
	script := d.Script()
	if asJSON {
		return writeJSON(cmd, map[string]any{
			"target": d.Target(), "vendor": d.Vendor(), "baseline": d.Baseline(), "digest": d.Digest(), "require_active": d.RequireActive(), "expected": d.Expected(), "script": script,
		})
	}
	p := &printer{w: cmd.OutOrStdout()}
	p.f("离线预览：目标设备 %s（%s），下发 %d 条，回退 %d 条。\n", d.Target().Label(), d.Vendor(), len(script.Commands), len(script.Rollback))
	if d.RequireActive() {
		p.f("下发前须确认目标为 HA 活动成员。\n")
	}
	p.f("方案摘要 %s\n", d.Digest())
	if verbosity > 0 {
		p.f("配置基线 %s\n预期配置指纹 %s\n", d.Baseline(), d.Expected())
	}
	printCommands(p, "下发命令", script.Commands)
	printCommands(p, "回退命令", script.Rollback)
	return p.err
}

func (o *options) proposedChange(cmd *cobra.Command, in intentFlags, loaded workflow.Loaded, platform bootstrap.Platform, doc *planfile.Document) (*design.Plan, error) {
	if doc != nil {
		plan, _, err := doc.ReplayContext(cmd.Context(), loaded.Firewall, platform, o.deps.Now())
		if errors.Is(err, planfile.ErrReview) {
			return nil, fmt.Errorf("设备 %s 的当前配置或验证结果与已审阅方案不一致，请基于最新配置重新导出方案：%w", doc.Target().Label(), err)
		}
		return plan, err
	}
	in.logSetting = o.logSetting
	opts := intakeOptions(map[string]bootstrap.Platform{loaded.Host: platform}, map[string]*firemon.Firewall{loaded.Host: loaded.Firewall})
	intent, err := in.intent(&printer{w: cmd.ErrOrStderr()}, opts)
	if err != nil {
		return nil, err
	}
	return design.New(loaded.Firewall, design.Options{Now: o.deps.Now, Naming: platform.Naming, Capabilities: platform.Capabilities}).PlanContext(cmd.Context(), intent)
}

func printCommands(p *printer, label string, commands []change.Command) {
	if len(commands) == 0 {
		return
	}
	p.f("\n%s（%d 条）\n", label, len(commands))
	for _, c := range commands {
		p.f("%s\n", c.Display())
	}
}

var deploymentPhaseText = map[deploy.Phase]string{
	deploy.Skipped: "未执行", deploy.Pending: "待确认", deploy.Partial: "已部分写入",
	deploy.Confirmed: "已确认", deploy.Unconfirmed: "结果未确认", deploy.Failed: "失败",
}
