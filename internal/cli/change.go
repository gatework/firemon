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
	"strings"
	"time"

	"github.com/gatework/netops/operator"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/bootstrap"

	"github.com/gatework/netops/change"
	ncli "github.com/gatework/netops/cli"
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
	if o.deps.operatorEnvironment != "" && p.Environment != o.deps.operatorEnvironment {
		return &usageError{errors.New("设备回读要求方案绑定当前服务环境的清单成员")}
	}
	getenv := o.deps.Getenv
	layout := o.deps.layout()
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
		if cmp.Or(profile.SSH.Port, 22) != p.SSHPort {
			return errors.New("设备环境的 SSH 端口已改变")
		}
		envFile = cmp.Or(envFile, profile.EnvFile)
		profile.EnvFile = envFile
		o.profile = profile
	}
	return o.overlayCredentials(cmd.Context(), cmp.Or(o.settings, layout.ConfigPath()), envFile, getenv)
}

type changeFlags struct {
	plan                     bool
	show, apply, verify      string
	planFile, confirm, authz string
	verbosity                int
	leaseTTL                 time.Duration
	intent                   intentFlags
}

func newChangeCmd(o *options) *cobra.Command {
	var f changeFlags
	cmd := &cobra.Command{
		Use: "change (--plan | --show 引用 | --apply 方案摘要 --confirm 方案摘要 | --verify 执行ID)", Short: "审阅防火墙变更、执行及回读",
		Example: "  firemon change --show ./plans/device.json\n  firemon change --plan --src 192.0.2.1 --dst 198.51.100.2 --service 443\n  firemon change --apply PLAN_ID --confirm DIGEST\n  firemon change --verify ATTEMPT",
		Args:    f.validate,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := o.findJournal(cmd, cmp.Or(f.show, f.apply, f.verify, stringFlag(cmd, "rollback-of"))); err != nil {
				return err
			}
			root := o.changeJournal(cmd)
			switch changeAction(cmd) {
			case "plan":
				if o.cloudInput() || cloudArtifactCommand(cmd) {
					return o.cloudPlan(cmd)
				}
				return o.issuePlan(cmd, f.intent, root, f.planFile, f.verbosity)
			case "show":
				if ok, err := o.showCloud(cmd, f.show); ok || err != nil {
					return err
				}
				return o.showChange(cmd, root, f.show, f.verbosity)
			case "apply":
				if ok, err := o.runCloudChange(cmd, f.apply, false); ok || err != nil {
					return err
				}
				p, err := o.approvedPlan(cmd, root, f.apply, f.planFile, f.confirm)
				if err != nil {
					return err
				}
				return o.executeChange(cmd, p, root, "", f)
			default:
				return o.verifyChange(cmd, root, f)
			}
		},
	}
	flags := cmd.Flags()
	flags.BoolVar(&f.plan, "plan", false, "生成并保存已验证的方案，可用 --plan-file 导入审批文件")
	flags.StringVar(&f.show, "show", "", "离线审阅方案摘要、审批文件或执行记录 REF")
	flags.StringVar(&f.apply, "apply", "", "执行指定摘要的方案，须用 --confirm 确认完整方案摘要")
	flags.StringVar(&f.verify, "verify", "", "按原下发执行 ID 回读复核；旧版云回执可使用原方案摘要")
	flags.String("journal", "", "计划与执行记录的私有目录")
	flags.StringVar(&f.planFile, "plan-file", "", "规划或执行时核对已导出的单设备 JSON 审批文件")
	flags.StringVar(&f.confirm, "confirm", "", "确认已审阅的完整方案摘要")
	flags.StringVar(&f.authz, "authz", "", "设备授权策略文件")
	flags.DurationVar(&f.leaseTTL, "lease-ttl", time.Hour, "设备租约时长，执行期间自动续约")
	flags.CountVarP(&f.verbosity, "verbose", "v", "显示设计依据和配置指纹")
	f.intent.register(cmd)
	o.read.Bind(cmd)
	cmd.MarkFlagsMutuallyExclusive("plan", "show", "apply", "verify")
	return cmd
}

// changeAction retains the original action-specific report schemas and settings.
func changeAction(cmd *cobra.Command) string {
	if cmd.Name() == "change" {
		for _, name := range []string{"plan", "show", "apply", "verify"} {
			if cmd.Flags().Changed(name) {
				return name
			}
		}
	}
	return ""
}

const intentOptions = "src dst service from-zone to-zone virtual-router name description schedule no-log override-deny nat nat-ip nat-port egress"

func (f *changeFlags) validate(cmd *cobra.Command, args []string) error {
	if err := usageArgs(cobra.NoArgs)(cmd, args); err != nil {
		return err
	}
	if err := cmd.ValidateFlagGroups(); err != nil {
		return &usageError{err}
	}
	action := changeAction(cmd)
	if action == "" || !f.plan && strings.TrimSpace(f.show) == "" && f.apply == "" && f.verify == "" {
		return &usageError{errors.New("请选择 --plan、--show REF、--apply PLAN_ID 或 --verify ATTEMPT")}
	}
	if err := f.validateOptions(cmd, action); err != nil {
		return err
	}
	for _, name := range []string{"journal", "authz", "plan-file", "script", "rollback-of", "cloud-target", "cloud-snapshot", "topology"} {
		if flag := cmd.Flags().Lookup(name); flag.Changed && strings.TrimSpace(flag.Value.String()) == "" {
			return &usageError{fmt.Errorf("--%s 需要非空路径", name)}
		}
	}
	if f.leaseTTL <= 0 {
		return &usageError{errors.New("--lease-ttl 需要正时长")}
	}
	switch action {
	case "plan":
		if err := f.validateCloudPlan(cmd); err != nil {
			return err
		}
		if f.planFile == "" && !cmd.Flags().Changed("rollback-of") && (f.intent.src == "" || f.intent.dst == "" || f.intent.service == "") {
			return &usageError{errors.New("请指定 --src、--dst 和 --service，或用 --plan-file 导入已审阅方案")}
		}
	case "show":
		if strings.HasPrefix(f.show, "-") {
			return &usageError{errors.New("--show 需要方案、执行 ID 或文件路径；以 - 起始的文件名请使用 ./ 路径")}
		}
	case "apply":
		if !evidence.Digest(f.apply).Valid() {
			return &usageError{errors.New("--apply 需要已审阅的完整方案摘要")}
		}
		if err := ncli.ConfirmDigest(evidence.Digest(f.apply), f.confirm); err != nil {
			return &usageError{err}
		}
	case "verify":
		if !isAttemptID(f.verify) && !evidence.Digest(f.verify).Valid() {
			return &usageError{errors.New("--verify 需要完整的原下发执行 ID")}
		}
	}
	return nil
}

func (f *changeFlags) validateCloudPlan(cmd *cobra.Command) error {
	flags := cmd.Flags()
	cloudSource := flags.Changed("cloud-target") || flags.Changed("cloud-snapshot")
	if flags.Changed("rollback-of") {
		if !evidence.Digest(stringFlag(cmd, "rollback-of")).Valid() || f.planFile != "" || flags.Changed("script") || cloudSource || cloudScopeFlags(cmd) {
			return &usageError{errors.New("--rollback-of 仅接受已执行的云方案摘要")}
		}
	}
	if flags.Changed("script") && !strings.HasSuffix(f.planFile, ".cloudplan") {
		return &usageError{errors.New("--script 需要 --plan-file 指定原 .cloudplan 审批文件")}
	}
	if flags.Changed("require-explicit") && !cloudSource {
		return &usageError{errors.New("--require-explicit 需要云策略表")}
	}
	return nil
}

func (f *changeFlags) validateOptions(cmd *cobra.Command, action string) error {
	for _, group := range []struct {
		accepted bool
		options  string
	}{
		{action == "plan" && f.planFile == "", intentOptions},
		{action == "plan", "select exclude live offline snapshot timezone predefined-service topology cloud-snapshot cloud-target script rollback-of require-explicit"},
		{action == "plan" || action == "show", "verbose"},
		{action == "apply" || action == "plan", "plan-file"},
		{action == "apply", "confirm"},
		{action == "apply" || action == "verify", "authz lease-ttl"},
		{action != "show", "host vendor ssh-user port known-hosts command-timeout env-file"},
	} {
		if group.accepted {
			continue
		}
		for name := range strings.FieldsSeq(group.options) {
			if cmd.Flags().Changed(name) {
				return &usageError{fmt.Errorf("--%s 不适用于所选变更操作", name)}
			}
		}
	}
	return nil
}

func (o *options) showChange(cmd *cobra.Command, root, ref string, verbosity int) error {
	switch {
	case evidence.Digest(ref).Valid():
		p, err := workflow.InspectPlan(cmd.Context(), root, ref)
		if err != nil {
			return err
		}
		if operator.ReviewingChange(cmd.Context()) {
			if err := p.Document.CheckModel(); err != nil {
				return err
			}
			if p.Environment != o.deps.operatorEnvironment {
				return errors.New("firemon: managed plan environment mismatch")
			}
			return operator.ReviewChange(cmd.Context(), ref, []device.Device{p.Target}, "deploy", struct {
				Binding planfile.Binding
				Plan    json.RawMessage
			}{p.Binding, p.Document.Bytes()})
		}
		return o.printPlan(cmd, p.Document, p.Binding, verbosity)
	case isAttemptID(ref):
		r, err := workflow.ShowAttempt(cmd.Context(), root, ref)
		if err != nil {
			return err
		}
		p, err := workflow.InspectPlan(cmd.Context(), root, r.Plan)
		if err != nil {
			return err
		}
		return o.printAttempt(cmd, r, p.Document)
	default:
		doc, err := o.readReviewFile(cmd, ref, true)
		if err != nil {
			return err
		}
		return previewReview(cmd, o.json, verbosity, doc)
	}
}

func isAttemptID(ref string) bool {
	if len(ref) != 32 || ref != strings.ToLower(ref) {
		return false
	}
	_, err := hex.DecodeString(ref)
	return err == nil
}

func (o *options) executeChange(cmd *cobra.Command, p *workflow.StoredPlan, root, source string, f changeFlags) error {
	if err := o.matchEndpoint(cmd, p); err != nil {
		return err
	}
	return o.runChange(cmd, p, root, source, evidence.Digest(f.confirm), f.authz, f.leaseTTL)
}

func (o *options) verifyChange(cmd *cobra.Command, root string, f changeFlags) error {
	if ok, err := o.runCloudChange(cmd, f.verify, true); ok || err != nil {
		return err
	}
	if !isAttemptID(f.verify) {
		return &usageError{errors.New("--verify 需要原下发执行 ID，旧云回执可使用其完整摘要")}
	}
	r, err := workflow.ShowAttempt(cmd.Context(), root, f.verify)
	if err != nil {
		return err
	}
	if r.Operation != "apply" {
		return &usageError{errors.New("请指定原下发记录的执行 ID")}
	}
	p, err := workflow.LoadPlan(cmd.Context(), root, r.Plan)
	if err != nil {
		return err
	}
	return o.executeChange(cmd, p, root, f.verify, f)
}

// approvedPlan compares both inputs with the operator's confirmation before creating state.
func (o *options) approvedPlan(cmd *cobra.Command, root, ref, path, confirm string) (*workflow.StoredPlan, error) {
	var portable *planfile.Document
	if path != "" {
		doc, err := o.readReview(cmd, path)
		if err != nil {
			return nil, err
		}
		if string(doc.Digest()) != ref {
			return nil, &usageError{errors.New("--plan-file 与指定摘要不一致")}
		}
		portable = doc
	}
	if err := ncli.ConfirmDigest(evidence.Digest(ref), confirm); err != nil {
		return nil, err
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
	if err := o.indexChange(cmd, b.Environment, root, ref, "", ""); err != nil {
		return nil, err
	}
	return workflow.LoadPlan(cmd.Context(), root, ref)
}

func (o *options) portableBinding(cmd *cobra.Command, doc *planfile.Document) (planfile.Binding, error) {
	if b, ok := doc.Source(); ok {
		return b, nil
	}
	b := planfile.Binding{Target: doc.Target(), TimeZone: cmp.Or(o.timezone, "UTC"), SSHPort: cmp.Or(o.device.port, 22)}
	layout := o.deps.layout()
	profile, err := layout.ReadEnvironment(cmd.Context(), o.environmentName, "")
	if err != nil || profile == nil {
		return b, err
	}
	inv, err := inventory.ReadFile(cmd.Context(), profile.Inventory)
	if err != nil {
		return b, err
	}
	target, ok := inv.ByAddr(b.Target.Mgmt)
	if !ok || target.Platform != b.Target.Platform {
		return b, &usageError{errors.New("审批设备与环境清单不符")}
	}
	b.Environment, b.Target, b.SSHPort = profile.Name, target, cmp.Or(profile.SSH.Port, 22)
	return b, nil
}

func (o *options) matchEndpoint(cmd *cobra.Command, p *workflow.StoredPlan) error {
	if o.device.host != "" {
		ip, err := netip.ParseAddr(o.device.host)
		if err != nil || ip.Unmap() != p.Target.Mgmt {
			return &usageError{errors.New("管理地址与方案不一致")}
		}
	}
	if cmd.Flags().Changed("port") && o.device.port != p.SSHPort || o.vendor != "" && o.vendor != p.Document.Vendor().String() || o.environmentName != "" && o.environmentName != p.Environment {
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
	if err := o.indexChange(cmd, b.Environment, root, string(doc.Digest()), "", ""); err != nil {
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
	b.TimeZone, b.ServiceOverrides, b.SSHPort = fw.Location().String(), platform.ServiceOverrides, cmp.Or(o.device.port, 22)
	if b.Environment != "" {
		layout := o.deps.layout()
		profile, err := layout.ReadEnvironment(cmd.Context(), b.Environment, "")
		// A portable baseline can be reviewed before an execution environment
		// exists. Its explicit SSH port (or 22) is still sealed in the artifact.
		if b.Snapshot != "" && errors.Is(err, os.ErrNotExist) {
			return nil
		}

		if err != nil {
			return err
		}
		if profile == nil {
			return errors.New("缺少源设备环境")
		}
		b.SSHPort = cmp.Or(profile.SSH.Port, 22)
		if cmd.Flags().Changed("port") && o.device.port != b.SSHPort {
			return &usageError{errors.New("SSH 端口与设备环境不同")}
		}
	}
	return nil
}

func (o *options) runChange(cmd *cobra.Command, p *workflow.StoredPlan, root, source string, confirm evidence.Digest, authz string, ttl time.Duration) error {
	if source == "" && !p.Document.RequireActive() {
		// A sealed HA approval names the physical member. Deploy will check
		// its observed role on the session before using the approval.
		if err := o.checkPolicyTarget(memberIdentity{name: p.Target.ID, hostname: p.Target.Name, host: p.Target.Mgmt.String()}); err != nil {
			return err
		}
	}
	o.device.host, o.device.port = p.Target.Mgmt.String(), p.SSHPort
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
		client, err := o.profileDeviceClient(platform, p.TimeZone, ssh)
		if err != nil {
			return nil, guard, nil, err
		}
		publisher := *o
		if p.Environment != "" {
			publisher.read.Environment = p.Environment
		}
		publication, closeFn, err := publisher.preparePublication(cmd.Context(), filepath.Join(root, "observations"), platform, p.Document, source != "")
		if err != nil {
			return nil, guard, nil, err
		}
		closePublication = closeFn
		return client.OpenTarget(p.Target), guard, publication, nil
	}
	r, err := workflow.RunChange(cmd.Context(), root, p, source, confirm, connect, o.deps.Now)
	if r.ID != "" {
		err = errors.Join(err, o.indexChange(cmd, p.Environment, root, r.Plan, r.ID, r.Status))
	}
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
			ModelVersion  int             `json:"model_version"`
			Bypassed      []string        `json:"bypassed_denies,omitempty"`
			Script        change.Script   `json:"script"`
		}{b, d.Digest(), d.Vendor(), d.Baseline(), d.Expected(), d.RequireActive(), d.CheckModel() == nil, d.ModelVersion(), d.BypassedDenies(), d.Script()})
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

	if r.Record.Status == "" && r.Writes == "" {
		out.f("未取得设备执行回执\n")
	} else {
		out.f("设备写入 %s，配置回读 %s，设备保存或提交 %s，缓存 %s\n", deploymentPhase(r.Writes), deploymentPhase(r.Readback), deploymentPhase(r.Persistence), deploymentPhase(r.Snapshot))
	}
	if r.CandidateBatch && r.Persistence != deploy.Confirmed {
		out.f("%s\n", candidateProgress(r.Receipt))
	}
	if r.Environment != "" {
		out.f("环境 %s  归档 %s\n", term.SingleLine(r.Environment), deploymentPhase(r.Archive))
	}
	if r.ObjectIndex != "" {
		out.f("对象索引 %s\n", deploymentPhase(r.ObjectIndex))
	}
	if r.Observation != "" {
		out.f("核验 %s  配置指纹 %s\n", r.Observation, r.Record.Observed)
	}
	if r.Readback == deploy.Confirmed && !r.ObservedAt.IsZero() && r.Record.Observed.Valid() {
		if r.Observation == "" {
			out.f("配置指纹 %s\n", r.Record.Observed)
		}
		out.f("运行配置回读于 %s\n", r.ObservedAt.Format(time.RFC3339Nano))
	}
	if r.Failure != "" {
		out.f("失败原因 %s\n", r.Failure)
	}
	printAttemptRecovery(out, stringFlag(cmd, "journal"), r)
	return out.err
}

// Recovery follows the physical write. A publication failure after confirmed
// persistence needs a fresh observation, while a partial write needs review.
func printAttemptRecovery(out *printer, root string, r workflow.AttemptResult) {
	if r.Operation != "apply" || r.Status != "incomplete" || !r.MayHaveWritten() {
		return
	}
	if r.Writes != deploy.Confirmed || r.Readback != deploy.Confirmed || r.Persistence != deploy.Confirmed {
		rec := r.Record
		if !r.CandidateBatch && !r.NativeCommit && len(rec.Commands) > 0 {
			out.f("已记录完成 %d/%d 条命令\n", rec.Acked, len(rec.Commands))
			if i := rec.Pending; i != nil && *i >= 0 && *i < len(rec.Commands) {
				out.f("待核对第 %d 条命令：%s\n", *i+1, term.SingleLine(rec.Commands[*i]))
			}
		}
		out.f("请核对设备当前配置，再决定回退范围。\n")
	}
	// Replaying an approval may return a receipt from an earlier invocation.
	original := r.Origin
	if original == "" && !r.Previous {
		original = r.ID
	}
	if isAttemptID(original) && root == term.SingleLine(root) {
		out.f("按原下发记录回读复核：firemon change --verify %s", original)
		if root != "" {
			out.f(" --journal %s", quoteArgument(root))
		}
		out.f("\n")
	}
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
