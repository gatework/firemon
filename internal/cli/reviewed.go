package cli

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/device"
	roster "github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/store/disk"
	"github.com/gatework/netops/v2/term"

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
	return o.exportMember(cmd, dir, t, plan, nil)
}

func (o *options) exportMember(cmd *cobra.Command, dir string, t fleetCluster, plan *design.Plan, segment *planfile.PartialOrder) (string, error) {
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
	e, err := o.sealReview(cmd, t, plan, target, segment)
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
	o.printReviewCommand(cmd, "change", "--show", path)
	return path, nil
}

// Print a runnable handoff only for an artifact successfully written by this invocation.
func (o *options) printReviewCommand(cmd *cobra.Command, command, action, path string) {
	if o.json {
		return
	}
	if strings.HasPrefix(path, "-") {
		path = "./" + path
	}
	args := []string{cmp.Or(o.deps.Program, "firemon"), command, action, path}
	if environment := cmp.Or(o.orderEnvironment(), o.read.Environment); environment != "" {
		args = append(args, "--environment", environment)
	}
	if o.noSettings {
		args = append(args, "--no-settings")
	} else if cmd.Flags().Changed("settings") {
		args = append(args, "--settings", o.settings)
	}
	if journal := stringFlag(cmd, "journal"); journal != "" {
		args = append(args, "--journal", journal)
	}
	cmd.PrintErrln(term.ShellCommand(args))
}

// sealReview records the inventory identity and acquisition settings of the evaluated
// physical member. A standalone configuration can only bind the management endpoint.
func (o *options) sealReview(cmd *cobra.Command, t fleetCluster, plan *design.Plan, target device.Device, segment *planfile.PartialOrder) (change.Envelope, error) {
	member := t.Devices[0]
	meta := change.Meta{Created: o.deps.Now().UTC(), Ticket: plan.Intent.Name}
	active := member.HA || len(t.Devices) > 1
	if o.fixedSet == nil && o.profile == nil {
		return planfile.SealSelection(cmd.Context(), t.Firewall, t.Platform, plan, target, meta, active, planfile.Selection{Source: planfile.Source{Snapshot: member.Evidence.Snapshot}, Segment: segment})
	}
	b, err := o.reviewBinding(cmd, target)
	if err != nil {
		return change.Envelope{}, err
	}
	if err := o.bindSource(cmd, &b, t.Firewall, t.Platform); err != nil {
		return change.Envelope{}, err
	}
	return planfile.SealSelection(cmd.Context(), t.Firewall, t.Platform, plan, target, meta, active, planfile.Selection{Binding: &b, Segment: segment})
}

func (o *options) reviewBinding(cmd *cobra.Command, target device.Device) (planfile.Binding, error) {
	var b planfile.Binding
	if set := o.fixedSet; set != nil {
		for _, m := range set.Manifest.Members {
			if m.Device.Mgmt == target.Mgmt && m.Device.Platform == target.Platform && m.Status == "available" {
				return planfile.Binding{Target: m.Device, Environment: set.Manifest.Environment, Snapshot: set.ID}, nil
			}
		}
		return b, errors.New("快照中缺少已评估的物理设备")
	}
	inv, err := roster.ReadFile(cmd.Context(), o.profile.Inventory)
	if err != nil {
		return b, err
	}
	d, ok := inv.ByAddr(target.Mgmt)
	if !ok || d.Platform != target.Platform {
		return b, errors.New("设备清单与已评估的物理设备不符")
	}
	observed := o.evidence
	for i := range o.fleetEvidence {
		if o.fleetEvidence[i].Device == d.ID {
			observed = &o.fleetEvidence[i]
			break
		}
	}
	if observed == nil || observed.Receipt == nil || observed.Environment != o.profile.Name || observed.Device != d.ID ||
		observed.Receipt.Device.Mgmt != d.Mgmt || observed.Receipt.Device.Platform != d.Platform || observed.View != d.Labels["view"] {
		return b, errors.New("设备身份、环境或视图与采集回执不一致")
	}
	return planfile.Binding{Target: d, Environment: o.profile.Name}, nil
}

func reviewTarget(inv *inventory.Inventory, platforms map[string]bootstrap.Platform, cluster string) fleetCluster {
	return fleetCluster{Name: cluster, Firewall: inv.Firewall(cluster), Platform: platforms[inv.Primary(cluster)], Devices: inv.Devices(cluster)}
}

// readReview binds the CLI to the envelope before opening a transport.
func (o *options) readReview(cmd *cobra.Command, path string) (*planfile.Document, error) {
	return o.readReviewFile(cmd, path, false)
}

func (o *options) readReviewFile(cmd *cobra.Command, path string, inspect bool) (*planfile.Document, error) {
	for flag := range strings.FieldsSeq(intentOptions) {
		if cmd.Flags().Changed(flag) {
			return nil, &usageError{fmt.Errorf("--plan-file 已固定变更范围，不能同时指定 --%s", flag)}
		}
	}
	b, _, err := disk.ReadFile(cmd.Context(), path, 64<<20)
	if err != nil {
		return nil, &usageError{err}
	}
	doc, err := planfile.Inspect(b)
	if err == nil && !inspect {
		err = doc.CheckModel()
	}
	if errors.Is(err, planfile.ErrModelVersion) {
		return nil, &usageError{fmt.Errorf("方案文件 %s 使用了不同版本的策略模型。请用当前版本从配置重新生成并复核方案：%w", path, err)}
	}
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
	if env := doc.ObservationSource().Environment; env != "" && o.read.Environment != "" && o.read.Environment != env {
		return nil, &usageError{fmt.Errorf("方案来自环境 %s，与 --environment %s 不一致", env, o.read.Environment)}
	}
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
		result := map[string]any{
			"target": d.Target(), "vendor": d.Vendor(), "baseline": d.Baseline(), "digest": d.Digest(), "require_active": d.RequireActive(), "expected": d.Expected(), "script": script,
			"model_version": d.ModelVersion(), "requires_new_approval": d.CheckModel() != nil,
		}
		if scope := d.ScopeDigest(); scope != "" {
			result["scope_digest"] = scope
			result["segment"] = d.Segment()
		}
		if src := d.ObservationSource(); src != (planfile.Source{}) {
			result["source"] = src
		}
		if ids := d.BypassedDenies(); len(ids) > 0 {
			result["bypassed_denies"] = ids
		}
		return writeJSON(cmd, result)
	}
	p := &printer{w: cmd.OutOrStdout()}
	p.f("离线预览：目标设备 %s（%s），下发 %d 条，回退 %d 条。\n", d.Target().Label(), d.Vendor(), len(script.Commands), len(script.Rollback))
	if d.CheckModel() != nil {
		p.f("历史策略模型 %d。执行前需要重新生成并审批方案。\n", d.ModelVersion())
	}
	if ids := d.BypassedDenies(); len(ids) > 0 {
		p.f("涉及拒绝规则 %s\n", strings.Join(ids, "、"))
	}
	if segment := d.Segment(); segment != nil {
		printSegment(p, segment)
		p.f("单独确认范围 --confirm-scope %s\n", d.ScopeDigest())
	}
	if d.RequireActive() {
		p.f("下发前须确认目标为 HA 活动成员。\n")
	}
	p.f("方案摘要 %s\n", d.Digest())
	if verbosity > 0 {
		p.f("配置基线 %s\n预期配置指纹 %s\n", d.Baseline(), d.Expected())
		if src := d.ObservationSource(); src.Environment != "" {
			p.f("方案来源：环境 %s，成员 %s", src.Environment, src.Member)
			if src.View != "" {
				p.f("，视图 %s", src.View)
			}
			p.f("\n")
		} else if src.Snapshot != "" {
			p.f("方案来源：快照 %s\n", src.Snapshot)
		}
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
	notes := cmd.ErrOrStderr()
	if o.json {
		notes = io.Discard
	}
	intent, err := in.intent(&printer{w: notes}, opts)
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

func printSegment(p *printer, s *planfile.Segment) {
	p.f("分段方案，整单仍待复核。当前集群 %s\n", term.SingleLine(s.Cluster))
	for _, r := range s.Rows {
		p.f("第 %d 行  %s", r.Line, term.SingleLine(r.Ticket))
		if len(r.Dependencies) > 0 {
			p.f("  依赖行 %v", r.Dependencies)
		}
		p.f("\n")
		for _, scope := range r.Verified {
			p.f("  已验证  %s\n", term.SingleLine(accessScopeText(scope)))
		}
		for _, scope := range r.Pending {
			p.f("  待复核  %s  %s\n", term.SingleLine(accessScopeText(scope)), term.SingleLine(issueText(scope.ReviewIssue)))
		}
		if r.Issue.Code != "" && len(r.Pending) == 0 {
			p.f("  待复核  %s\n", term.SingleLine(issueText(r.Issue)))
		}
	}
}
