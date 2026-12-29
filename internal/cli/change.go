package cli

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	nboot "github.com/gatework/netops/v2/bootstrap"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/operator"

	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/planfile"
)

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
	flags.String("journal", "", "旧版参数，改用 --environment 选择执行环境")
	flags.StringVar(&f.planFile, "plan-file", "", "规划或执行时核对已导出的单设备 JSON 审批文件")
	flags.String("confirm-scope", "", "单独确认已验证的分段范围摘要，整单仍待复核")
	flags.StringVar(&f.confirm, "confirm", "", "确认已审阅的完整方案摘要")
	flags.StringVar(&f.authz, "authz", "", "设备授权策略文件")
	flags.DurationVar(&f.leaseTTL, "lease-ttl", time.Hour, "设备租约时长，执行期间自动续约")
	flags.CountVarP(&f.verbosity, "verbose", "v", "显示设计依据和配置指纹")
	f.intent.register(cmd)
	o.read.Bind(cmd)
	cmd.MarkFlagsMutuallyExclusive("plan", "show", "apply", "verify")
	ncli.DescribeChangeActions(cmd, nil, []string{"confirm"})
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

const intentOptions = "strict src dst service application from-zone to-zone virtual-router name description schedule no-log override-deny nat nat-ip nat-port egress"

func (f *changeFlags) validate(cmd *cobra.Command, args []string) error {
	if err := usageArgs(cobra.NoArgs)(cmd, args); err != nil {
		return err
	}
	if err := cmd.ValidateFlagGroups(); err != nil {
		return &usageError{err}
	}
	if cmd.Flags().Changed("application") && strings.TrimSpace(f.intent.application) == "" {
		return &usageError{errors.New("--application 需要一个应用名称")}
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
			return missingTraffic(f.intent.src, f.intent.dst, f.intent.service, "请指定 --src、--dst 和 --service，或用 --plan-file 导入已审阅方案")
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
		{action == "apply", "confirm-scope"},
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
		p, err := filestore.InspectPlan(cmd.Context(), root, ref)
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
		p, err := filestore.InspectPlan(cmd.Context(), root, r.Plan)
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

func (o *options) executeChange(cmd *cobra.Command, p *filestore.StoredPlan, root, source string, f changeFlags) error {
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
	p, err := filestore.LoadPlan(cmd.Context(), root, r.Plan)
	if err != nil {
		return err
	}
	return o.executeChange(cmd, p, root, f.verify, f)
}

func (o *options) runChange(cmd *cobra.Command, p *filestore.StoredPlan, root, source string, confirm evidence.Digest, authz string, ttl time.Duration) error {
	if source == "" && !p.Document.RequireActive() {
		// A sealed HA approval names the physical member. Deploy will check
		// its observed role on the session before using the approval.
		if err := o.checkPolicyTarget(cmd.Context(), memberIdentity{name: p.Target.ID, hostname: p.Target.Name, host: p.Target.Mgmt.String()}); err != nil {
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
		reader := *o
		reader.timezone, reader.timezoneDefault = p.TimeZone, p.TimeZoneFallback
		client, err := reader.profileDeviceClient(platform, p.TimeZone, ssh)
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
		return publication.bind(client.OpenTarget(p.Target)), guard, publication.Publication, nil
	}
	if source == "" {
		if err := o.bindJournal(cmd); err != nil {
			return err
		}
	}
	r, err := workflow.RunChange(cmd.Context(), o.journals, p, source, confirm, stringFlag(cmd, "confirm-scope"), connect, o.deps.Now)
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
