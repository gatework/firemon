package cli

import (
	"encoding/json"
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/change"
	"github.com/gatework/netops/store/disk"

	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/planfile"
)

func (o *options) exportPlan(cmd *cobra.Command, dir string, t fleetCluster, plan *design.Plan) (string, error) {
	if dir == "" || !plan.Ready() {
		return "", nil
	}
	if len(t.Devices) == 0 || !t.Devices[0].Evaluated {
		return "", fmt.Errorf("%s 缺少已评估的物理设备", t.Name)
	}
	member := t.Devices[0]
	target, err := netconnector.Target(t.Platform.Vendor, member.Host)
	if err != nil {
		return "", &usageError{fmt.Errorf("%s 缺少有效管理地址，请在库存中填写，或为本地配置指定 --host：%w", member.Name, err)}
	}
	target.Name = member.Name
	e, err := planfile.Seal(t.Firewall, t.Platform, plan, target, change.Meta{Created: o.deps.Now().UTC(), Ticket: plan.Intent.Name}, member.HA || len(t.Devices) > 1)
	if err != nil {
		return "", fmt.Errorf("%s 方案导出：%w", member.Name, err)
	}
	b, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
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
	for _, flag := range []string{"src", "dst", "service", "from-zone", "to-zone", "virtual-router", "at", "name", "description", "schedule", "no-log", "nat", "nat-ip", "nat-port", "egress"} {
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
		return nil, &usageError{err}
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
		return nil, &usageError{fmt.Errorf("方案绑定设备 %s，实际目标不一致", to.Label())}
	}
	o.vendor = doc.Vendor().String()
	return doc, nil
}

func previewReview(cmd *cobra.Command, asJSON bool, d *planfile.Document) error {
	script := d.Script()
	if asJSON {
		return writeJSON(cmd.OutOrStdout(), map[string]any{
			"target": d.Target(), "vendor": d.Vendor(), "baseline": d.Baseline(), "digest": d.Digest(), "require_active": d.RequireActive(), "script": script,
		})
	}
	p := &printer{w: cmd.OutOrStdout()}
	p.f("方案设备 %s\n方案摘要 %s\n配置基线 %s\n要求 HA 活动成员 %s\n\n下发命令\n", d.Target().Label(), d.Digest(), d.Baseline(), yesNo(d.RequireActive()))
	for _, c := range script.Commands {
		p.f("%s\n", c.Display())
	}
	p.f("\n回退命令\n")
	for _, c := range script.Rollback {
		p.f("%s\n", c.Display())
	}
	return p.err
}

func (o *options) deployProposal(in intentFlags, loaded workflow.Loaded, platform bootstrap.Platform, doc *planfile.Document) (workflow.Proposal, error) {
	if doc != nil {
		plan, s, err := doc.Replay(loaded.Firewall, platform, o.deps.Now())
		return workflow.Proposal{Plan: plan, Script: s, Review: doc}, err
	}
	in.logSetting = o.logSetting
	intent, err := in.intent(platform.Services)
	if err != nil {
		return workflow.Proposal{}, err
	}
	return workflow.Propose(loaded.Firewall, platform, intent, o.deps.Now)
}
