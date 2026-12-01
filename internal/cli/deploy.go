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
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/planfile"
)

const deployExample = `  # 在仓库根目录用随附配置演练。block 退出 3 表示已有经过验证的变更方案。
  (
    set -e
    review=$(mktemp -d)
    rc=0
    firemon block --config vendors/paloalto/testdata/basic.conf --host 192.0.2.80 \
      --dst 198.51.100.91 --service tcp/54321 --plan-out "$review" --json >"$review/ticket.json" || rc=$?
    test "$rc" -eq 3
    plan=$(jq -er '.result | select(length == 1) | .[0].artifact' "$review/ticket.json")
    jq '{target, baseline, digest, script}' "$plan"
    firemon deploy --plan-file "$plan"
  )`

func newDeployCmd(o *options) *cobra.Command {
	var in intentFlags
	var apply, yes bool
	var journalRoot, authzPath, planPath string
	var leaseTTL time.Duration
	cmd := &cobra.Command{
		Use:   "deploy",
		Short: "离线预览已审阅的方案，或在目标设备上设计和执行变更",
		Long: "search、block 和 converge --plan 可以用 --plan-out 导出验证通过的设备方案。\n" +
			"核对文件中的目标、配置基线、下发及回退命令，用 deploy --plan-file 文件离线预览。\n" +
			"也可以读取设备运行配置，直接设计并预览变更。加 --apply 执行时会核验基线并记录进度。\n" +
			"Hillstone 回读核对后保存，PAN-OS 提交后回读核对。",
		Example: deployExample,
		Args:    usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.file != "" {
				return &usageError{errors.New("deploy 直接读取设备，不要指定 --config")}
			}
			if journalRoot == "" {
				journalRoot = defaultJournalRoot(o.deps.Getenv)
			}
			reviewed, done, err := o.prepareReview(cmd, planPath, journalRoot, apply)
			if done || err != nil {
				return err
			}
			// --snapshot-name names the stored snapshot to refresh after the
			// change; the configuration itself is read from the device.
			refresh := o.snapshot
			o.snapshot = ""
			loaded, platform, err := o.load(cmd.Context())
			if err != nil {
				return o.failedReview(cmd, journalRoot, reviewed, err)
			}
			prop, err := o.deployProposal(in, loaded, platform, reviewed)
			if err != nil {
				return o.failedReview(cmd, journalRoot, reviewed, err)
			}
			if err := previewDeployment(cmd, o.json, apply, yes, prop, loaded.Firewall); err != nil {
				return err
			}
			if !apply {
				return nil
			}
			if prop.Plan.Verified && prop.Plan.Status == design.StatusNoChange && len(prop.Plan.Changes) == 0 &&
				len(prop.Plan.Conflicts) == 0 && len(prop.Plan.Unknown) == 0 {
				return nil
			}
			if err := deploy.CheckPlan(prop.Plan); err != nil {
				return fmt.Errorf("整份工单尚未通过下发验证：%w", err)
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
	f.StringVar(&planPath, "plan-file", "", "预览已审阅的设备方案；加 --apply 时在同一设备重验证并下发")
	f.BoolVar(&apply, "apply", false, "把变更下发到设备（默认只演练）")
	f.BoolVar(&yes, "yes", false, "加 --apply 时不再询问确认")
	f.StringVar(&journalRoot, "journal", "", "下发日志目录（默认 ~/.local/share/gatework/firemon/deploy）")
	f.StringVar(&authzPath, "authz", "", "设备变更权限策略文件")
	f.DurationVar(&leaseTTL, "lease-ttl", time.Hour, "设备租约时长，执行期间自动续约")
	return cmd
}

// prepareReview resolves work that a sealed plan can complete offline.
func (o *options) prepareReview(cmd *cobra.Command, path, journalRoot string, apply bool) (*planfile.Document, bool, error) {
	if path == "" {
		return nil, false, nil
	}
	doc, err := o.readReview(cmd, path)
	if err != nil {
		return nil, false, err
	}
	if !apply {
		return doc, true, previewReview(cmd, o.json, doc)
	}
	found, err := o.previousReview(cmd, journalRoot, doc)
	return doc, found, err
}

func previewDeployment(cmd *cobra.Command, asJSON, apply, yes bool, prop workflow.Proposal, fw *firemon.Firewall) error {
	if asJSON && apply && deploy.CheckPlan(prop.Plan) == nil {
		if yes {
			return nil
		}
		// The machine-readable receipt goes to stdout after execution.
		preview := &cobra.Command{}
		preview.SetOut(cmd.ErrOrStderr())
		return printProposal(preview, false, prop, fw)
	}
	return printProposal(cmd, asJSON, prop, fw)
}

func (o *options) push(cmd *cobra.Command, platform bootstrap.Platform, prop workflow.Proposal, journalRoot string, guard deploy.Guard, name string) error {
	client, err := o.device.client(platform, o.deps)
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
		return errors.Join(err, writeJSON(cmd, out))
	}
	p := &printer{w: cmd.OutOrStdout()}
	if receipt.Previous {
		p.f("显示先前的执行回执，本次未发送命令\n")
	}
	phase := func(value deploy.Phase) string { return text(deploymentPhaseText, value, string(value)) }
	p.f("\n下发结果：%s，设备写入 %s，配置回读 %s，设备持久化 %s，快照 %s，日志 %s\n",
		text(executionStatusText, receipt.Record.Status, string(receipt.Record.Status)), phase(receipt.Writes),
		phase(receipt.Readback), phase(receipt.Persistence), phase(receipt.Snapshot), dir)
	if receipt.Snapshot == deploy.Skipped && receipt.Persistence == deploy.Confirmed && err == nil {
		p.f("如需更新设备快照，请运行 firemon collect 并指定快照名\n")
	}
	if err != nil && receipt.MayHaveWritten() {
		if len(script.Rollback) != 0 {
			p.f("回退命令见本次审阅的方案\n")
		}
		p.f("请按回执核对设备，不会自动重发\n")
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
				return failed(errors.New("设备有多个快照，请用 --snapshot-name 指定"))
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
