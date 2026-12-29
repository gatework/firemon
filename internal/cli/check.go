package cli

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	ncli "github.com/gatework/netops/v2/cli"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/adapter/dns"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
)

// checkFlags are the inputs of the check command: free-form text the
// operator pastes, read by intake.
type checkFlags struct {
	src, dst, service, application string
	fromZone, toZone               string
	nat                            natFlags
	name, description              string
	plan, resolve                  bool
	verbosity, flowPage            int
	noDesign, explain              bool
	vr, at, schedule               string
	evaluatedAt                    time.Time
	noLog                          bool
	strict                         bool
	overrideDeny                   bool
	users, urlCategories           []string
	until                          string
	file, format, planOut          string
}

func (f *checkFlags) queryOnlyFlag() string {
	if f.explain {
		return "--explain"
	}
	if f.at != "" {
		return "--at"
	}
	return "--no-design"
}

func (f *checkFlags) view(single bool) reportView {
	return reportView{access: !f.plan, detail: f.verbosity >= 1, verbose: f.verbosity >= 2, single: single}
}

func newCheckCmd(o *options) *cobra.Command {
	var f checkFlags
	cmd := &cobra.Command{
		Use:   "search (--src 源地址 --dst 目的地址 --service 服务 | --file 工单.csv)",
		Short: "逐台核查首条命中策略，为未放通的流量设计放通方案。",
		Long: "默认使用最近采集的配置，输入源地址、目的地址和服务即可查询。用 firemon collect 更新配置，加 --live 可在本次查询时重新采集。\n\n" +
			"根据安全区域保护的网段、路由和接口定位防火墙，逐台核对地址转换，并按设备上的策略顺序判定访问结果。透明或混合部署可在清单中绑定区域网段，也可指定已知的入、出区域。\n\n" +
			"默认按设备列出命中的放通和拒绝策略，每条原文前标明实际命中的申请源、目的和服务。随后列出拟新增或修改的策略、风险及变更、回退命令。工单中还有待确认流量时，已独立验证的物理设备变更仍可导出，待确认范围单列。\n" +
			"只想知道策略通不通，用 --no-design 逐项查看源、目的和服务的当前判定。超过 64 对时按范围汇总，用 --flow-page 指定页码。加 -v 可展开区域、对象和策略字段，加 -vv 可追踪逐跳路径与 NAT。\n" +
			"退出码 0 表示无需变更，3 表示需要变更，4 表示路径、匹配条件或方案仍需核实，2 表示输入或参数错误，1 表示运行失败。",
		Example: "  firemon search --src 192.0.2.0/24 --dst 198.51.100.25,203.0.113.10 --service 3306\n" +
			"  firemon search --file tickets.csv --plan-out ./plans",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return &usageError{fmt.Errorf("不接受位置参数 %q：请用 --src 源地址 --dst 目的地址 --service 服务", args)}
			}
			if err := o.validateDeviceDNS(cmd); err != nil {
				return err
			}
			if f.explain && (o.cloudInput() || o.read.Live || f.resolve || f.file != "" || cmd.Flags().Changed("offline") && !o.read.Offline) {
				return explainUsage()
			}
			return f.validateSearch(cmd)
		},
		RunE: func(cmd *cobra.Command, _ []string) error { return o.runSearch(cmd, f) },
	}
	fl := cmd.Flags()
	fl.BoolVar(&o.deviceDNS, "device-dns", false, "配合 --live 在同一会话只读采集设备 FQDN 缓存")
	fl.StringVar(&o.deviceDNSFile, "device-dns-file", "", "读取与物理设备、虚拟系统和配置指纹绑定的 DNS 证据 JSON")
	bindFlowFlags(cmd, &f.src, &f.dst, &f.service)
	fl.StringVar(&f.application, "application", "", "限制端口上的具体应用，如 --service 443 --application ssh。独立申请用 --service 443,app:ssh")
	fl.StringVar(&f.fromZone, "from-zone", "", "报文进入防火墙的安全区域")
	fl.StringVar(&f.toZone, "to-zone", "", "报文离开防火墙的安全区域")
	fl.StringVar(&f.vr, "virtual-router", "", "源端虚拟路由器（省略时按保护区域绑定或设备默认路由表定位）")
	fl.StringVar(&f.at, "at", "", "仅核查指定时刻的访问状态及时间计划，时刻用 RFC 3339 表示")
	fl.StringVar(&f.schedule, "schedule", "", "新建策略使用的已有时间计划")
	fl.StringVar(&f.file, "file", "", fmt.Sprintf("批量工单 CSV 文件最多 %d MiB、%d 单，每行 工单号,源,目的,服务[,源区域,目的区域,有效期,描述,应用]，首行可为表头。按行评估，后续工单以此前已验证的变更为基础", maxBatchBytes>>20, maxTickets))
	fl.IntVar(&f.flowPage, "flow-page", 0, "逐对核对源目组合的页码，从 1 开始，每页最多 64 对；工单结论和变更方案涵盖整个请求")
	fl.StringVar(&f.planOut, "plan-out", "", "导出已验证的物理设备方案 JSON，整单可判定时另附 .order。云策略变更导出 .cloudplan、.fw 和回退脚本")
	fl.StringVar(&f.until, "until", "", "限时开通：新建策略到该时刻失效，如 2026-12-31（当天 23:59 止）或 2026-12-31T18:00")
	fl.BoolVar(&f.noLog, "no-log", false, "新建策略不开启日志（默认记录会话开始和结束）")
	fl.StringVar(&f.name, "name", "", "新建策略名称，例如工单号（默认按日期和序号生成）")
	fl.StringVar(&f.description, "description", "", "新建策略描述（默认由策略名生成）")
	fl.BoolVar(&f.explain, "explain", false, "仅离线核对单条物理防火墙工单，逐段展示判定前提、策略流量和首命中，不设计变更")
	fl.BoolVar(&f.noDesign, "no-design", false, "业务查询，逐项显示源、目的、服务和当前策略的通断结论")
	fl.BoolVar(&f.resolve, "resolve", false, fmt.Sprintf("在线设备或环境查询时解析域名。一次命令共用 %d 个不同域名和 %s 解析预算，缺少回答的域名待确认", dns.DefaultMaxNames, dns.DefaultTotalTimeout))
	fl.BoolVar(&f.strict, "strict", false, "按严格模式核查；对无法判定的匹配条件保留可能命中，不采用默认推断")
	fl.BoolVar(&f.overrideDeny, "override-deny", false, "为单条工单设计显式拒绝的例外，需核实审批范围与冲突规则")
	fl.StringSliceVar(&f.users, "user", nil, "源用户、所属组或角色，多个值用逗号分隔；PAN-OS 可用 known-user、unknown 或 pre-logon 表明身份状态（设备登录用 --ssh-user）")
	fl.StringSliceVar(&f.urlCategories, "url-category", nil, "请求的 URL 分类，用于判定按 URL 分类匹配的策略")
	fl.CountVarP(&f.verbosity, "verbose", "v", "-v 展开引用对象、组成员和解析后的策略字段，补充配置来源、HA 成员及判定依据。-vv 再显示逐跳路径、NAT 和候选策略")
	f.nat.register(fl)
	return cmd
}

// Read commands consume archived evidence until an operator requests a network read.
func (o *options) applySearchReadDefault(cmd *cobra.Command) {
	if o.read.Live || cmd.Flags().Changed("offline") {
		return
	}
	switch cmd.CommandPath() {
	case "firemon change":
		o.read.Offline = changeAction(cmd) == "plan"
	case "firemon search", "firemon block", "firemon parse", "firemon health", "firemon zones suggest", "firemon nat", "firemon usage", "firemon audit", "firemon converge", "firemon converge plan":
		resolve, _ := cmd.Flags().GetBool("resolve")
		o.read.Offline = !resolve
	}
}

func missingTraffic(src, dst, service, message string) error {
	field := "service"
	if strings.TrimSpace(src) == "" {
		field = "src"
	} else if strings.TrimSpace(dst) == "" {
		field = "dst"
	}
	return &usageError{ncli.WithIssue(errors.New(message), field, "required")}
}

func (f *checkFlags) validateSource(cmd *cobra.Command) error {
	if f.file == "" {
		var missing []string
		for _, field := range []struct{ name, value string }{{"src", f.src}, {"dst", f.dst}, {"service", f.service}} {
			if strings.TrimSpace(field.value) == "" {
				missing = append(missing, "--"+field.name)
			}
		}
		switch len(missing) {
		case 0:
		case 3:
			return missingTraffic(f.src, f.dst, f.service, "请提供 --src 源地址 --dst 目的地址 --service 服务，或用 --file 读取 CSV")
		default:
			return missingTraffic(f.src, f.dst, f.service, "缺少 "+strings.Join(missing, " "))
		}
	}
	if f.file != "" {
		if f.overrideDeny {
			return &usageError{errors.New("--override-deny 仅用于单条工单")}
		}
		for _, flag := range []string{"src", "dst", "service", "application", "name"} {
			if cmd.Flags().Changed(flag) {
				return &usageError{fmt.Errorf("--file 从 CSV 读取每单请求，请在工单行中填写 --%s 对应的值", flag)}
			}
		}
	}
	return nil
}

func (f *checkFlags) validateSearch(cmd *cobra.Command) error {
	if cmd.Flags().Changed("flow-page") && f.flowPage < 1 {
		return &usageError{errors.New("--flow-page 从 1 开始，请指定正整数页码")}
	}
	if cmd.Flags().Changed("file") && strings.TrimSpace(f.file) == "" {
		return &usageError{errors.New("--file 需要 CSV 文件路径")}
	}
	if cmd.Flags().Changed("application") && strings.TrimSpace(f.application) == "" {
		return &usageError{errors.New("--application 需要一个应用名称")}
	}
	if err := f.validateSource(cmd); err != nil {
		return err
	}
	if cmd.Flags().Changed("at") {
		at, err := time.Parse(time.RFC3339, f.at)
		if err != nil {
			return &usageError{fmt.Errorf("--at %q 不是 RFC 3339 时刻，例如 2026-11-18T09:00:00+08:00", f.at)}
		}
		f.evaluatedAt, f.noDesign = at, true
	}
	f.noDesign = f.noDesign || f.explain
	f.plan = !f.noDesign
	if !f.plan {
		for _, flag := range []string{"plan-out", "name", "description", "no-log", "schedule", "until", "override-deny", "nat", "nat-ip", "nat-port", "egress"} {
			if cmd.Flags().Changed(flag) {
				return &usageError{fmt.Errorf("--%s 用于设计变更，%s 仅核查现有配置，请选择一种操作", flag, f.queryOnlyFlag())}
			}
		}
	}
	return nil
}

func explainUsage() error {
	return &usageError{ncli.WithIssue(errors.New("--explain 只适用于离线单条物理设备查询，请移除在线、云策略或批量参数"), "explain", "unsupported")}
}

func (o *options) runSearch(cmd *cobra.Command, f checkFlags) error {
	if f.explain && (o.cloudInput() || o.read.Live) {
		return explainUsage()
	}
	if o.cloudInput() && o.file != "" {
		return o.hybridSearch(cmd, f)
	}
	if o.cloudInput() {
		return o.cloudSearch(cmd, f)
	}
	if ok, err := o.discoverCloudSearch(cmd, f); ok || err != nil {
		return err
	}
	if cmd.Flags().Changed("require-explicit") {
		return &usageError{errors.New("--require-explicit 需要选择阿里云策略表")}
	}
	return o.check(cmd, f)
}

func (o *options) check(cmd *cobra.Command, f checkFlags) error {
	o.searchStoredDNS = !o.deviceDNS
	f.format = o.format
	inv, platforms, fws, err := o.checkFleet(cmd)
	if err != nil {
		return err
	}
	if o.deviceDNSFile != "" {
		inv, err = importDeviceDNS(cmd.Context(), inv, o.deviceDNSFile)
		if err != nil {
			return &usageError{err}
		}
	}
	inputs := intakeOptions(platforms, fws)
	if f.file != "" {
		return o.batch(cmd, f, f.format, inv, platforms, inputs)
	}
	a, err := o.answer(cmd, f, inv, platforms, fws, inputs)
	if err != nil {
		return err
	}
	if f.explain {
		a.rep.DecisionDetails, a.rep.DetailsTruncated, err = access.Explain(cmd.Context(), a.trace, fws)
		if err != nil {
			return err
		}
	}
	if f.planOut != "" {
		row := ticket{Line: 1, ID: f.name, Src: f.src, Dst: f.dst, Service: f.service, Application: f.application, FromZone: f.fromZone, ToZone: f.toZone, Until: f.until, Description: f.description}
		if err := o.prepareBatch(cmd, f.planOut, inv, platforms, []ticketResult{{Ticket: row, Report: &a.rep}}); err != nil {
			return err
		}
	}
	if err := o.writeReport(cmd, f.format, a.rep, f.view(o.single())); err != nil {
		return err
	}
	return a.rep.exit()
}

// answer is one request answered: the report and the plans behind it.
type answer struct {
	plans []inventory.ClusterPlan
	rep   searchReport
	trace inventory.Trace
}

// answer locates the request of f across inv, designs the changes it
// needs and builds the report, scripts attached.
func (o *options) answer(cmd *cobra.Command, f checkFlags, inv *inventory.Inventory, platforms map[string]bootstrap.Platform, fws map[string]*firemon.Firewall, inputs intake.Options) (answer, error) {
	proposal, err := o.assess(cmd.Context(), cmd, f, inv, fws, inputs)
	if err != nil {
		return answer{}, err
	}
	return renderAnswer(proposal, platforms)
}

func (o *options) assess(ctx context.Context, cmd *cobra.Command, f checkFlags, inv *inventory.Inventory, fws map[string]*firemon.Firewall, inputs intake.Options) (access.Proposal, error) {
	if !f.plan && f.until != "" {
		return access.Proposal{}, &usageError{fmt.Errorf("工单有效期用于设计限时变更，%s 仅核查现状，请删除有效期或切换到设计模式", f.queryOnlyFlag())}
	}
	inputs.Application = f.application
	in, err := intake.Parse(f.src, f.dst, f.service, inputs)
	if err != nil {
		if f.file == "" && f.format != formatJSON {
			p := &printer{w: cmd.ErrOrStderr()}
			printNotes(p, in.Notes)
		}
		return access.Proposal{}, &usageError{err}
	}
	nat, err := f.nat.intent()
	if err != nil {
		return access.Proposal{}, &usageError{err}
	}
	if nat != nil && len(in.Targets) > 1 {
		return access.Proposal{}, &usageError{errors.New("一个 NAT 变更只能指定一个服务目标，请分别申请")}
	}
	scope := in.BaseScope()
	scope.FromZone, scope.ToZone, scope.VirtualRouter = f.fromZone, f.toZone, f.vr
	scope.Users, scope.URLCategories = f.users, f.urlCategories
	req := query.ForScope(scope)
	req.Strict, req.At = f.strict, f.evaluatedAt
	if f.resolve && len(in.DstDomains) > 0 {
		req.RequireResolvedDomains = true
		req.Resolved = o.dns.resolve(ctx, in.DstDomains)
		if err := ctx.Err(); err != nil {
			return access.Proposal{}, err
		}
	}
	started := time.Now()
	analyzer := access.NewAnalyzer(inv).WithOptions(access.Options{
		Input: in, FlowPage: f.flowPage, Resolved: req.Resolved, RequireResolvedDomains: req.RequireResolvedDomains,
		MissingConfigurations: o.missingConfigs,
	})
	var proposal access.Proposal
	if f.plan {
		until, deadlineErr := o.searchDeadline(ctx, f, inv, req, fws, in.Targets, nat != nil)
		if deadlineErr != nil {
			return access.Proposal{}, deadlineErr
		}
		intent := design.ForScope(scope)
		intent.Schedule, intent.Until, intent.Strict = f.schedule, until, f.strict
		intent.Name, intent.Description, intent.NAT = f.name, f.description, nat
		intent.NoLog, intent.LogSetting = f.noLog, o.logSetting
		intent.Override = f.overrideDeny
		proposal, err = analyzer.PlanTargets(ctx, intent, in.Targets)
	} else {
		proposal.Assessment, err = analyzer.EvaluateTargets(ctx, req, in.Targets)
	}
	o.stage(ctx, "evaluate", started, err)
	if err != nil {
		return access.Proposal{}, err
	}
	return proposal, nil
}

func renderAnswer(proposal access.Proposal, platforms map[string]bootstrap.Platform) (answer, error) {
	result := newSearchReport(proposal.Assessment)
	if err := attachScripts(&result.Assessment, platforms); err != nil {
		return answer{}, err
	}
	if err := attachOwnershipCandidates(&result, proposal.OwnershipCandidates, platforms); err != nil {
		return answer{}, err
	}
	return answer{rep: result, plans: proposal.Plans, trace: result.Trace}, nil
}

// A local deadline follows the clocks of every device the request crosses.
func (o *options) searchDeadline(ctx context.Context, f checkFlags, inv *inventory.Inventory, req query.Request, fws map[string]*firemon.Firewall, targets []firemon.ServiceTarget, publication bool) (time.Time, error) {
	var crossings []inventory.Crossing
	if f.until != "" && !publication {
		for _, target := range targets {
			trace, err := inv.LocateContext(ctx, req.WithTarget(target))
			if err != nil {
				return time.Time{}, err
			}
			crossings = append(crossings, trace.Crossings...)
		}
	}
	return o.untilTime(f.until, fws, crossings)
}

func attachOwnershipCandidates(result *searchReport, candidates []inventory.ClusterPlan, platforms map[string]bootstrap.Platform) error {
	for _, candidate := range candidates {
		for i := range result.Firewalls {
			fw := &result.Firewalls[i]
			if fw.Cluster != candidate.Cluster {
				continue
			}
			script, err := platforms[fw.EvaluatedMember.Name].Render(candidate.Plan)
			if err != nil {
				return fmt.Errorf("%s 生成候选变更：%w", firewallLabel(*fw), err)
			}
			fw.Candidate = &script
			result.ReviewReason = issueText(access.ReviewIssue{Code: access.AmbiguousOwnership})
		}
	}
	return nil
}

// Output formats of search.
const (
	formatText     = "text"
	formatMarkdown = "markdown"
	formatJSON     = "json"
)

// writeReport writes one report in the chosen format.
func (o *options) writeReport(cmd *cobra.Command, format string, rep searchReport, view reportView) error {
	switch format {
	case formatJSON:
		return o.writeReadResult(cmd, rep)
	case formatMarkdown:
		return printMarkdown(cmd.OutOrStdout(), rep, view)
	default:
		if !view.detail {
			return printBrief(cmd.OutOrStdout(), rep, view)
		}
		return printReport(cmd.OutOrStdout(), rep, view)
	}
}

// attachScripts renders each verified plan once for the ticket and all output formats.
func attachScripts(rep *access.Assessment, platforms map[string]bootstrap.Platform) error {
	for i := range rep.Firewalls {
		f := &rep.Firewalls[i]
		if !f.Plan.Ready() {
			continue
		}
		script, err := platforms[f.EvaluatedMember.Name].Render(f.Plan)
		if err != nil {
			return fmt.Errorf("%s 生成变更命令：%w", firewallLabel(*f), err)
		}
		f.Scripts = []design.Script{script}
	}
	return nil
}

// single reports an explicitly addressed device or local configuration.
