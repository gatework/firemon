package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/apply"
	"github.com/gatework/netops/change"
	"github.com/gatework/netops/term"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/planfile"
)

func newDeployCmd(o *options) *cobra.Command {
	var in intentFlags
	var apply, yes bool
	var journalRoot, authzPath, planPath, refresh string
	var verbosity int
	var leaseTTL time.Duration
	cmd := &cobra.Command{
		Use:   "deploy",
		Short: "预览设备变更方案，核验目标和配置基线后执行下发",
		Long: "用 --plan-file 离线审阅已导出的设备方案，或用 --host 和访问条件读取设备配置并设计变更。\n" +
			"默认仅预览。指定 --apply 时先列出目标和完整下发命令，确认后再执行。设备配置基线已变化时停止。\n" +
			"StoneOS 写入后回读并保存；PAN-OS 提交后回读。执行回执分别记录写入、回读、保存或提交及快照更新结果。",
		Example: "  firemon deploy --plan-file plans/edge.json -vv\n" +
			"  firemon deploy --plan-file plans/edge.json --ssh-user netops --apply\n" +
			"  firemon deploy --host 192.0.2.1 --vendor hillstone --ssh-user netops --src 10.0.0.5 --dst 172.16.0.10 --service tcp/443",
		Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := validateDeployment(cmd, apply, planPath, in); err != nil {
				return err
			}
			if journalRoot == "" {
				journalRoot = defaultJournalRoot(o.deps.Getenv)
			}
			reviewed, done, err := o.prepareReview(cmd, planPath, journalRoot, apply, verbosity)
			if done || err != nil {
				return err
			}
			loaded, platform, err := o.load(cmd.Context())
			if err != nil {
				return o.failedReview(cmd, journalRoot, reviewed, err)
			}
			prop, err := o.deployProposal(cmd, in, loaded, platform, reviewed)
			if err != nil {
				return o.failedReview(cmd, journalRoot, reviewed, err)
			}
			if err := previewDeployment(cmd, o.json, apply, verbosity, prop, loaded, platform); err != nil {
				return err
			}
			if prop.Plan.Verified && prop.Plan.Status == design.StatusNoChange && len(prop.Plan.Changes) == 0 &&
				len(prop.Plan.Conflicts) == 0 && len(prop.Plan.Unknown) == 0 {
				return nil
			}
			if err := deploy.CheckPlan(prop.Plan); err != nil {
				return errUndecided
			}
			if !apply {
				return nil
			}
			prompt := term.Prompt{In: cmd.InOrStdin(), Out: cmd.ErrOrStderr(), Interactive: o.deps.Interactive}
			if err := prompt.ConfirmContext(cmd.Context(), "确认把以上命令下发到设备？", "yes", yes); err != nil {
				if errors.Is(err, term.ErrAborted) {
					return fmt.Errorf("未确认，没有发送任何命令：%w", err)
				}
				return err
			}
			guard, err := bootstrap.Guard(cmd.Context(), o.deps.Getenv, authzPath, leaseTTL)
			if err != nil {
				return err
			}
			return o.push(cmd, platform, prop, journalRoot, guard, refresh)
		},
	}
	in.register(cmd)
	f := cmd.Flags()
	f.StringVar(&planPath, "plan-file", "", "读取 search、block 或 converge plan 导出的单设备方案（JSON）")
	f.StringVar(&refresh, "refresh-snapshot", "", "执行成功后将设备回读配置写入此快照；省略时更新与管理地址及厂商唯一匹配的已有快照")
	f.CountVarP(&verbosity, "verbose", "v", "显示方案基线和变更明细；-vv 再列出完整下发与回退命令")
	f.BoolVar(&apply, "apply", false, "核对配置基线并将变更下发到目标设备")
	f.BoolVar(&yes, "yes", false, "加 --apply 时不再询问确认")
	f.StringVar(&journalRoot, "journal", "", "下发日志目录（默认 ~/.local/share/gatework/firemon/deploy）")
	f.StringVar(&authzPath, "authz", "", "设备变更权限策略文件")
	f.DurationVar(&leaseTTL, "lease-ttl", time.Hour, "设备租约时长，执行期间自动续约")
	return cmd
}

func validateDeployment(cmd *cobra.Command, apply bool, planPath string, in intentFlags) error {
	if !apply {
		for _, flag := range []string{"yes", "refresh-snapshot", "lease-ttl", "authz", "journal"} {
			if cmd.Flags().Changed(flag) {
				return &usageError{fmt.Errorf("--%s 仅用于执行设备变更，请同时指定 --apply 或移除此参数以预览", flag)}
			}
		}
	}
	if planPath == "" && (in.src == "" || in.dst == "" || in.service == "") {
		return &usageError{errors.New("请用 --plan-file 指定已审阅方案，或用 --host、--src、--dst、--service 指定目标设备与访问需求")}
	}
	return nil
}

// prepareReview resolves work that a sealed plan can complete offline.
func (o *options) prepareReview(cmd *cobra.Command, path, journalRoot string, apply bool, verbosity int) (*planfile.Document, bool, error) {
	if path == "" {
		return nil, false, nil
	}
	doc, err := o.readReview(cmd, path)
	if err != nil {
		return nil, false, err
	}
	if !apply {
		return doc, true, previewReview(cmd, o.json, verbosity, doc)
	}
	found, err := o.previousReview(cmd, journalRoot, doc)
	return doc, found, err
}

func previewDeployment(cmd *cobra.Command, asJSON, apply bool, verbosity int, prop workflow.Proposal, loaded workflow.Loaded, platform bootstrap.Platform) error {
	target, err := netconnector.Target(platform.Vendor, loaded.Host)
	if err != nil {
		return err
	}
	target.Name = loaded.Firewall.Hostname()
	var script change.Script
	if prop.Review != nil {
		target, script = prop.Review.Target(), prop.Review.Script()
	} else if len(prop.Script.Commands) > 0 {
		script = platform.DeploymentScript(prop.Script)
	}
	confirm := apply && prop.Plan.Ready()
	if asJSON && !confirm {
		changes := make([]string, 0, len(prop.Plan.Changes))
		for _, c := range prop.Plan.Changes {
			changes = append(changes, c.String())
		}
		return writeJSON(cmd.OutOrStdout(), proposalView{Plan: prop.Plan, Target: target, ChangeList: changes, Script: script})
	}
	p := &printer{w: cmd.OutOrStdout()}
	if confirm {
		p.w = cmd.ErrOrStderr()
	}
	p.f("目标设备 %s（%s）\n", target.Label(), platform.Vendor)
	printProposal(p, prop.Plan, loaded.Firewall, verbosity)
	if confirm || verbosity >= 2 {
		printCommands(p, "下发命令", script.Commands)
	}
	if verbosity >= 2 {
		printCommands(p, "回退命令", script.Rollback)
	}
	return p.err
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

func (o *options) push(cmd *cobra.Command, platform bootstrap.Platform, prop workflow.Proposal, journalRoot string, guard deploy.Guard, name string) error {
	client, err := o.device.client(platform, o.deps.Getenv, o.deps.Environ)
	if err != nil {
		return err
	}
	journal, dir, err := bootstrap.Journal(journalRoot)
	if err != nil {
		return err
	}
	refresh := o.snapshotRefresh(cmd.Context(), name, platform)
	receipt, err := workflow.Apply(cmd.Context(), client, platform, prop, journal, guard, refresh, o.deps.Now)
	if prop.Review != nil {
		return printReceipt(cmd, o.json, receipt, err, dir, prop.Review.Script(), prop.Review)
	}
	return printReceipt(cmd, o.json, receipt, err, dir, platform.DeploymentScript(prop.Script), nil)
}

// A concurrent invocation can finish after the first lookup but before replay.
func (o *options) failedReview(cmd *cobra.Command, root string, doc *planfile.Document, cause error) error {
	if doc == nil {
		return cause
	}
	found, err := o.previousReview(cmd, root, doc)
	if found {
		return err
	}
	return errors.Join(cause, err)
}

func (o *options) previousReview(cmd *cobra.Command, root string, doc *planfile.Document) (bool, error) {
	if _, err := os.Stat(root); errors.Is(err, os.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	j, dir, err := bootstrap.Journal(root)
	if err != nil {
		return false, err
	}
	script := doc.Script()
	r, found, err := deploy.PreviousReview(cmd.Context(), j, doc)
	if !found {
		return false, err
	}
	return true, printReceipt(cmd, o.json, r, err, dir, script, doc)
}

var deploymentPhaseText = map[deploy.Phase]string{
	deploy.Skipped: "未执行", deploy.Pending: "待确认", deploy.Partial: "已部分写入",
	deploy.Confirmed: "已确认", deploy.Unconfirmed: "结果未确认", deploy.Failed: "失败",
}

var executionStatusText = map[apply.Status]string{
	apply.StatusPlanned: "已计划", apply.StatusExecuting: "执行中", apply.StatusVerified: "已验证",
	apply.StatusSatisfied: "已满足", apply.StatusDryRun: "演练", apply.StatusFailed: "失败", apply.StatusUncertain: "结果未确认",
}

func printReceipt(cmd *cobra.Command, asJSON bool, receipt deploy.Receipt, err error, dir string, script change.Script, review deploy.Review) error {
	if receipt.Previous && (review == nil || receipt.ReviewDigest != review.Digest()) {
		// The original command journal contains the redacted forward script.
		// A different approval cannot establish the historical rollback.
		script = change.Script{Commands: change.Commands(receipt.Record.Commands...)}
	}
	if asJSON {
		out := struct {
			Receipt deploy.Receipt `json:"receipt"`
			Journal string         `json:"journal"`
			Script  change.Script  `json:"script"`
		}{receipt, dir, script}
		return errors.Join(err, writeJSON(cmd.OutOrStdout(), out))
	}
	p := &printer{w: cmd.OutOrStdout()}
	if receipt.Previous {
		p.f("显示先前的执行回执，本次未发送命令\n")
	}
	if target := receipt.Record.Identity.Device; target.Mgmt.IsValid() {
		p.f("目标设备 %s\n", target.Label())
	}
	phase := func(value deploy.Phase) string { return text(deploymentPhaseText, value, string(value)) }
	p.f("\n下发结果：%s，设备写入 %s，配置回读 %s，设备保存或提交 %s，快照 %s，日志 %s\n",
		text(executionStatusText, receipt.Record.Status, string(receipt.Record.Status)), phase(receipt.Writes),
		phase(receipt.Readback), phase(receipt.Persistence), phase(receipt.Snapshot), dir)
	if receipt.Snapshot == deploy.Skipped && receipt.Persistence == deploy.Confirmed && err == nil {
		p.f("如需更新设备快照，请运行 firemon collect 并指定快照名\n")
	}
	if err != nil && receipt.MayHaveWritten() {
		if review != nil && len(script.Rollback) != 0 {
			p.f("回退命令见本次审阅的方案\n")
		}
		p.f("请按回执核对设备当前配置与已确认的写入，再决定是否回退\n")
	}
	return errors.Join(err, p.err)
}

// defaultJournalRoot is the deploy journal root,
// ~/.local/share/gatework/firemon/deploy.
func defaultJournalRoot(getenv func(string) string) string {
	return dataDir(getenv, "deploy", "firemon-journal")
}

// snapshotRefresh selects the publication before the first device write.
// A collection during deployment therefore wins over an older readback.
func (o *options) snapshotRefresh(ctx context.Context, name string, platform bootstrap.Platform) deploy.Refresh {
	// Local selection failures belong to the snapshot phase of the receipt.
	failed := func(err error) deploy.Refresh {
		return func(context.Context, *firemon.Config, string) (bool, error) { return false, err }
	}
	store, err := bootstrap.OpenSnapshots(o.store)
	if err != nil {
		return failed(err)
	}
	snaps, err := store.List(ctx)
	if err != nil {
		return failed(err)
	}
	host, err := snapshotHost("", o.device.host)
	if err != nil {
		return failed(err)
	}
	explicit := name != ""
	var expected *filestore.Snapshot
	for i := range snaps {
		s := &snaps[i]
		if explicit {
			if s.Device == name {
				if _, err := snapshotHost(s.Host, host); err != nil || s.Vendor != platform.Vendor {
					return failed(fmt.Errorf("快照 %s 属于另一台设备", name))
				}
				expected = s
			}
			continue
		}
		if _, hostErr := snapshotHost(s.Host, host); s.Host != "" && hostErr == nil && s.Vendor == platform.Vendor {
			if name != "" {
				return failed(errors.New("该管理地址关联多个快照，请用 --refresh-snapshot 指定要更新的名称"))
			}
			name = s.Device
			expected = s
		}
	}
	if name == "" {
		return nil
	}
	return func(ctx context.Context, cfg *firemon.Config, raw string) (bool, error) {
		if cfg == nil || cfg.Vendor != platform.Vendor || raw == "" {
			return false, errors.New("设备未返回可保存的配置快照")
		}
		_, err := store.Refresh(ctx, filestore.Snapshot{
			Device: name, Host: host, CollectedAt: o.deps.Now().UTC(), Config: cfg, Raw: raw, ServiceBook: platform.Services,
		}, expected)
		return err == nil, err
	}
}
