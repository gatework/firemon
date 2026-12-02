package cli

import (
	"cmp"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/bootstrap"

	"github.com/gatework/netops/change"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/inventory"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/term"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/planfile"
)

// defaultJournalRoot locates private, per-user plans and execution evidence.
func defaultJournalRoot(getenv func(string) string) string {
	return dataDir(getenv, "deploy", "firemon-journal")
}

func (o *options) changeSource(cmd *cobra.Command) (workflow.Loaded, bootstrap.Platform, planfile.Binding, error) {
	var loaded workflow.Loaded
	var platform bootstrap.Platform
	var binding planfile.Binding
	if set := o.fixedSet; set != nil {
		var err error
		loaded, platform, binding.Target, err = o.loadFixed(cmd.Context())
		binding.Environment, binding.Snapshot = set.Manifest.Environment, set.ID
		return loaded, platform, binding, err
	}
	loaded, platform, err := o.load(cmd.Context())
	if err != nil {
		return loaded, platform, binding, err
	}
	ip, err := netip.ParseAddr(o.device.host)
	if err != nil {
		return loaded, platform, binding, &usageError{errors.New("请用 --host 指定计划的目标管理地址")}
	}
	key := platform.Vendor.PlatformKey()
	binding.Target = device.Device{Mgmt: ip, Platform: key, Name: loaded.Config.Hostname}.Normalize()
	if o.profile != nil {
		if o.evidence == nil || o.evidence.Receipt == nil {
			return loaded, platform, binding, errors.New("缺少设备身份回执")
		}
		binding.Environment = o.profile.Name
		inv, err := inventory.ReadFile(cmd.Context(), o.profile.Inventory)
		if err != nil {
			return loaded, platform, binding, err
		}
		target, ok := inv.ByAddr(ip)
		observed := o.evidence.Receipt.Device
		if !ok || target.ID != observed.ID || target.Mgmt != observed.Mgmt || target.Platform != observed.Platform {
			return loaded, platform, binding, errors.New("设备采集身份与清单不一致")
		}
		binding.Target = target
	}
	return loaded, platform, binding, err
}

func (o *options) changeCredentials(cmd *cobra.Command, p *workflow.StoredPlan) error {
	getenv := o.deps.Getenv
	layout := gatework(getenv)
	layout.Environ = o.deps.Environ
	envFile, _ := cmd.Flags().GetString("env-file")
	if p.Environment != "" {
		profile, err := layout.ReadEnvironment(cmd.Context(), p.Environment, "")
		if err != nil {
			return err
		}
		if profile == nil {
			return errors.New("原设备环境不可用")
		}
		inv, err := inventory.ReadFile(cmd.Context(), profile.Inventory)
		if err != nil {
			return err
		}
		d, ok := inv.ByAddr(p.Target.Mgmt)
		if !ok || d.ID != p.Target.ID || d.Platform != p.Target.Platform || d.Name != p.Target.Name || d.Role != p.Target.Role || d.Site != p.Target.Site || d.Vendor != p.Target.Vendor || d.Model != p.Target.Model || d.Version != p.Target.Version || !maps.Equal(d.Labels, p.Target.Labels) {
			return errors.New("设备清单身份已改变")
		}
		if cmp.Or(profile.SSH.Port, 22) != p.Port {
			return errors.New("设备环境的 SSH 端口已改变")
		}
		envFile = cmp.Or(envFile, profile.EnvFile)
		profile.EnvFile = envFile
		o.profile = profile
	}
	return o.overlayCredentials(cmd.Context(), cmp.Or(o.settings, layout.ConfigPath()), envFile, getenv)
}

func newChangeCmd(o *options) *cobra.Command {
	group := &cobra.Command{Use: "change", Short: "审阅防火墙变更、执行及回读"}
	var root, path string
	var verbosity int
	group.PersistentFlags().StringVar(&root, "journal", "", "计划与执行记录的私有目录")
	state := func() string { return cmp.Or(root, defaultJournalRoot(o.deps.Getenv)) }
	var in intentFlags
	plan := &cobra.Command{Use: "plan", Short: "生成设备变更方案，或重放并保存已导出的审批文件", Args: usageArgs(cobra.NoArgs), RunE: func(cmd *cobra.Command, _ []string) error { return o.issuePlan(cmd, in, state(), path, verbosity) }}
	in.register(plan)
	o.read.Bind(plan)
	plan.Flags().StringVar(&path, "plan-file", "", "重放 search、block 或 converge plan 导出的单设备 JSON 方案")
	plan.Flags().CountVarP(&verbosity, "verbose", "v", "显示设计依据和配置指纹")
	show := &cobra.Command{Use: "show <ref>", Short: "离线查看方案摘要、导出的方案文件或执行 ID", Args: usageArgs(cobra.ExactArgs(1)), RunE: func(cmd *cobra.Command, args []string) error {
		ref := args[0]
		switch {
		case evidence.Digest(ref).Valid():
			p, err := workflow.LoadPlan(cmd.Context(), state(), ref)
			if err != nil {
				return err
			}
			return o.printPlan(cmd, p.Document, p.Binding, verbosity)
		case isAttemptID(ref):
			r, err := workflow.ShowAttempt(cmd.Context(), state(), ref)
			if err != nil {
				return err
			}
			p, err := workflow.LoadPlan(cmd.Context(), state(), r.Plan)
			if err != nil {
				return err
			}
			return o.printAttempt(cmd, r, p.Document)
		default:
			doc, err := o.readReview(cmd, ref)
			if err != nil {
				return err
			}
			return previewReview(cmd, o.json, verbosity, doc)
		}
	}}
	show.Flags().CountVarP(&verbosity, "verbose", "v", "显示配置基线和预期配置指纹")
	group.AddCommand(plan, show, o.changeRun(state, false), o.changeRun(state, true))
	return group
}

func isAttemptID(ref string) bool {
	if len(ref) != 32 {
		return false
	}
	_, err := hex.DecodeString(ref)
	return err == nil
}

func (o *options) changeRun(state func() string, verify bool) *cobra.Command {
	use, short := "apply <plan>", "核验设备、审批摘要与配置基线后下发"
	if verify {
		use, short = "verify <attempt>", "回读原下发的设备并复核审批范围"
	}
	var confirm, authz, approvalFile string
	var ttl time.Duration
	cmd := &cobra.Command{Use: use, Short: short, Args: usageArgs(cobra.ExactArgs(1)), RunE: func(cmd *cobra.Command, args []string) error {
		root := state()
		for _, flag := range []string{"snapshot", "topology", "predefined-service", "timezone"} {
			if cmd.Flags().Changed(flag) {
				return &usageError{fmt.Errorf("方案已固定配置与解析选项，请在 change plan 时指定 --%s", flag)}
			}
		}
		var p *workflow.StoredPlan
		var source string
		var err error
		if verify {
			source = args[0]
			r, e := workflow.ShowAttempt(cmd.Context(), root, source)
			if e != nil {
				return e
			}
			if r.Operation != "apply" {
				return &usageError{errors.New("请指定原下发记录的执行 ID")}
			}
			p, err = workflow.LoadPlan(cmd.Context(), root, r.Plan)
		} else {
			p, err = o.approvedPlan(cmd, root, args[0], approvalFile, confirm)
		}
		if err != nil {
			return err
		}
		if err := o.matchEndpoint(cmd, p); err != nil {
			return err
		}
		return o.runChange(cmd, p, root, source, evidence.Digest(confirm), authz, ttl)
	}}
	if !verify {
		cmd.Flags().StringVar(&confirm, "confirm", "", "确认已审阅的完整方案摘要")
		cmd.Flags().StringVar(&approvalFile, "plan-file", "", "核对审批文件与指定的方案摘要")
	}
	cmd.Flags().StringVar(&authz, "authz", "", "设备授权策略文件")
	cmd.Flags().DurationVar(&ttl, "lease-ttl", time.Hour, "设备变更租约时长，执行期间自动续约")
	return cmd
}

// approvedPlan compares both inputs with the operator's confirmation before creating state.
func (o *options) approvedPlan(cmd *cobra.Command, root, ref, path, confirm string) (*workflow.StoredPlan, error) {
	if !evidence.Digest(confirm).Valid() {
		return nil, &usageError{errors.New("--confirm 需要已审阅的完整方案摘要")}
	}
	if path != "" && !evidence.Digest(ref).Valid() {
		return nil, &usageError{errors.New("指定 --plan-file 时位置参数须为方案摘要")}
	}
	var portable *planfile.Document
	if path != "" || !evidence.Digest(ref).Valid() {
		doc, err := o.readReview(cmd, cmp.Or(path, ref))
		if err != nil {
			return nil, err
		}
		if path != "" && string(doc.Digest()) != ref {
			return nil, &usageError{errors.New("--plan-file 与指定摘要不一致")}
		}
		ref, portable = string(doc.Digest()), doc
	}
	if confirm != ref {
		return nil, &usageError{errors.New("--confirm 与方案摘要不一致")}
	}
	p, err := workflow.LoadPlan(cmd.Context(), root, ref)
	if portable == nil || !(errors.Is(err, store.ErrNotFound) || errors.Is(err, os.ErrNotExist)) {
		return p, err
	}
	b, err := o.portableBinding(cmd, portable)
	if err != nil {
		return nil, err
	}
	if err := o.matchEndpoint(cmd, &workflow.StoredPlan{Binding: b, Document: portable}); err != nil {
		return nil, err
	}
	if err := workflow.StorePlan(cmd.Context(), root, portable, b, nil); err != nil {
		return nil, err
	}
	return workflow.LoadPlan(cmd.Context(), root, ref)
}

func (o *options) portableBinding(cmd *cobra.Command, doc *planfile.Document) (planfile.Binding, error) {
	if b, ok := doc.Source(); ok {
		return b, nil
	}
	b := planfile.Binding{Target: doc.Target(), Zone: cmp.Or(o.timezone, "UTC"), Port: cmp.Or(o.device.port, 22)}
	if o.read.Environment == "" {
		return b, nil
	}
	layout := gatework(o.deps.Getenv)
	layout.Environ = o.deps.Environ
	profile, err := layout.ReadEnvironment(cmd.Context(), o.read.Environment, "")
	if err != nil {
		return b, err
	}
	if profile == nil {
		return b, &usageError{errors.New("缺少指定的设备环境")}
	}
	inv, err := inventory.ReadFile(cmd.Context(), profile.Inventory)
	if err != nil {
		return b, err
	}
	target, ok := inv.ByAddr(b.Target.Mgmt)
	if !ok || target.Platform != b.Target.Platform {
		return b, &usageError{errors.New("审批设备与环境清单不符")}
	}
	b.Environment, b.Target, b.Port = profile.Name, target, cmp.Or(profile.SSH.Port, 22)
	return b, nil
}

func (o *options) matchEndpoint(cmd *cobra.Command, p *workflow.StoredPlan) error {
	if o.device.host != "" {
		ip, err := netip.ParseAddr(o.device.host)
		if err != nil || ip.Unmap() != p.Target.Mgmt {
			return &usageError{errors.New("管理地址与方案不一致")}
		}
	}
	if cmd.Flags().Changed("port") && o.device.port != p.Port || o.vendor != "" && o.vendor != p.Document.Vendor().String() || cmd.Flags().Changed("environment") && o.read.Environment != p.Environment {
		return &usageError{errors.New("设备身份与方案不一致")}
	}
	return nil
}

func (o *options) issuePlan(cmd *cobra.Command, in intentFlags, root, path string, verbosity int) error {
	var doc *planfile.Document
	var err error
	if path != "" {
		doc, err = o.readReview(cmd, path)
		if err != nil {
			return err
		}
	} else if in.src == "" || in.dst == "" || in.service == "" {
		return &usageError{errors.New("请指定 --src、--dst 和 --service，或用 --plan-file 导入已审阅方案")}
	}
	loaded, platform, b, err := o.changeSource(cmd)
	if err != nil {
		return err
	}
	if err := o.bindSource(cmd, &b, loaded.Firewall, platform); err != nil {
		return err
	}
	if doc != nil {
		if err := doc.CheckBinding(b); err != nil {
			return &usageError{fmt.Errorf("设备或配置来源与审批文件不一致：%w", err)}
		}
	}
	plan, err := o.proposedChange(cmd, in, loaded, platform, doc)
	if err != nil {
		return err
	}
	if !plan.Ready() {
		return o.reportDecision(cmd, plan, loaded.Firewall, verbosity)
	}
	if doc == nil {
		e, err := planfile.SealBoundContext(cmd.Context(), loaded.Firewall, platform, plan, change.Meta{Created: o.deps.Now().UTC(), Ticket: plan.Intent.Name}, loaded.Config.HAEnabled, b)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(e)
		if err != nil {
			return err
		}
		doc, err = planfile.Decode(raw)
		if err != nil {
			return err
		}
	}
	if err := workflow.StorePlan(cmd.Context(), root, doc, b, loaded.Config); err != nil {
		return err
	}
	if !o.json {
		out := &printer{w: cmd.OutOrStdout()}
		printProposal(out, plan, loaded.Firewall, verbosity)
		if out.err != nil {
			return out.err
		}
	}
	if path != "" {
		stored, err := workflow.LoadPlan(cmd.Context(), root, string(doc.Digest()))
		if err != nil {
			return err
		}
		b = stored.Binding
	}
	return o.printPlan(cmd, doc, b, verbosity)
}

func (o *options) reportDecision(cmd *cobra.Command, plan *design.Plan, fw *firemon.Firewall, verbosity int) error {
	var err error
	if o.json {
		err = o.writeReadResult(cmd, plan)
	} else {
		out := &printer{w: cmd.OutOrStdout()}
		printProposal(out, plan, fw, verbosity)
		err = out.err
	}
	if plan.Status != design.StatusNoChange || !plan.Verified || len(plan.Unknown) != 0 || len(plan.Conflicts) != 0 {
		return errors.Join(errUndecided, err)
	}
	return err
}

func (o *options) bindSource(cmd *cobra.Command, b *planfile.Binding, fw *firemon.Firewall, platform bootstrap.Platform) error {
	b.Zone, b.Services, b.Port = fw.Location().String(), platform.ServiceOverrides, cmp.Or(o.device.port, 22)
	if b.Environment != "" {
		layout := gatework(o.deps.Getenv)
		layout.Environ = o.deps.Environ
		profile, err := layout.ReadEnvironment(cmd.Context(), b.Environment, "")
		if err != nil {
			return err
		}
		if profile == nil {
			return errors.New("缺少源设备环境")
		}
		b.Port = cmp.Or(profile.SSH.Port, 22)
		if cmd.Flags().Changed("port") && o.device.port != b.Port {
			return &usageError{errors.New("SSH 端口与设备环境不同")}
		}
	}
	return nil
}

func (o *options) runChange(cmd *cobra.Command, p *workflow.StoredPlan, root, source string, confirm evidence.Digest, authz string, ttl time.Duration) error {
	o.device.host, o.device.port = p.Target.Mgmt.String(), p.Port
	var closePublication func() error
	connect := func(platform bootstrap.Platform) (deploy.Opener, deploy.Guard, *deploy.Publication, error) {
		var guard deploy.Guard
		if err := o.changeCredentials(cmd, p); err != nil {
			return nil, guard, nil, err
		}
		guard, err := bootstrap.Guard(cmd.Context(), o.deps.Getenv, authz, ttl)
		if err != nil {
			return nil, guard, nil, err
		}
		var ssh nboot.SSHSettings
		if o.profile != nil {
			ssh = o.profile.SSH
			if !cmd.Flags().Changed("command-timeout") && ssh.CommandTimeout > 0 {
				o.device.timeout = ssh.CommandTimeout
			}
		}
		client, err := o.profileDeviceClient(platform, p.Zone, ssh)
		if err != nil {
			return nil, guard, nil, err
		}
		if source != "" {
			return client.OpenTarget(p.Target), guard, nil, nil
		}
		publisher := *o
		if p.Environment != "" {
			publisher.read.Environment = p.Environment
		}
		publication, closeFn, err := publisher.preparePublication(cmd.Context(), filepath.Join(root, "observations"), platform, p.Document)
		if err != nil {
			return nil, guard, nil, err
		}
		closePublication = closeFn
		return client.OpenTarget(p.Target), guard, publication, nil
	}
	r, err := workflow.RunChange(cmd.Context(), root, p, source, confirm, connect, o.deps.Now)
	if closePublication != nil {
		err = errors.Join(err, closePublication())
	}
	if r.ReportUnconfirmed || errors.Is(err, deploy.ErrUnconfirmedExecution) || errors.Is(err, deploy.ErrNotApplied) || (err != nil && r.MayHaveWritten() && r.Persistence != deploy.Confirmed) {
		err = failure.Wrap(failure.CodeUnconfirmed, "change", err)
	}
	return errors.Join(err, o.printAttempt(cmd, r, p.Document))
}

func (o *options) printPlan(cmd *cobra.Command, d *planfile.Document, b planfile.Binding, verbosity int) error {
	if o.json {
		return o.writeReadResult(cmd, struct {
			planfile.Binding
			Digest        evidence.Digest `json:"digest"`
			Vendor        firemon.Vendor  `json:"vendor"`
			Baseline      evidence.Digest `json:"baseline"`
			Expected      evidence.Digest `json:"expected"`
			RequireActive bool            `json:"require_active"`
			Verified      bool            `json:"verified"`
			Script        change.Script   `json:"script"`
		}{b, d.Digest(), d.Vendor(), d.Baseline(), d.Expected(), d.RequireActive(), true, d.Script()})
	}
	return previewReview(cmd, false, verbosity, d)
}

func (o *options) printAttempt(cmd *cobra.Command, r workflow.AttemptResult, doc *planfile.Document) error {
	if o.json {
		script := doc.Script()
		if r.Previous && r.ReviewDigest != doc.Digest() {
			script = change.Script{Commands: change.Commands(r.Record.Commands...)}
		}
		return writeJSON(cmd, struct {
			workflow.AttemptResult
			Script change.Script `json:"script"`
		}{r, script})
	}
	out := &printer{w: cmd.OutOrStdout()}
	out.f("执行 %s  方案 %s\n", r.ID, r.Plan)
	if r.Source != "" {
		out.f("原下发 %s\n", r.Source)
	}
	if r.Previous {
		out.f("显示先前的执行回执，本次未发送命令\n")
	}
	if t := r.Record.Identity.Device; t.Mgmt.IsValid() {
		out.f("目标设备 %s\n", term.SingleLine(t.Label()))
	}

	out.f("设备写入 %s，配置回读 %s，设备保存或提交 %s，缓存 %s\n", deploymentPhase(r.Writes), deploymentPhase(r.Readback), deploymentPhase(r.Persistence), deploymentPhase(r.Snapshot))
	if r.CandidateBatch && r.Persistence != deploy.Confirmed {
		out.f("%s\n", candidateProgress(r.Receipt))
	}
	if r.Environment != "" {
		out.f("环境 %s  归档 %s\n", term.SingleLine(r.Environment), deploymentPhase(r.Archive))
	}
	if r.Observation != "" {
		out.f("核验 %s  配置指纹 %s\n", r.Observation, r.Record.Observed)
	}
	if r.Failure != "" {
		out.f("失败原因 %s\n", r.Failure)
	}
	return out.err
}

func candidateProgress(r deploy.Receipt) string {
	switch {
	case r.Persistence == deploy.Confirmed:
		return "设备已确认候选配置提交，请核对运行配置的回读结果。"
	case r.Record.Failure == failure.CodeRejected:
		return "设备拒绝了候选配置批次，请核对拒绝原因、候选配置和当前运行配置。"
	default:
		return "候选配置提交结果待核实，请核对候选配置与运行配置。若已生成提交作业，请核对作业的最终状态。"
	}
}

func deploymentPhase(p deploy.Phase) string { return text(deploymentPhaseText, p, string(p)) }
