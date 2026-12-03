package cli

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/dns"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/report"
	"github.com/gatework/firemon/traffic"
)

// checkFlags are the inputs of the check command: free-form text the
// operator pastes, read by intake.
type checkFlags struct {
	src, dst, service     string
	fromZone, toZone      string
	nat                   natFlags
	name, description     string
	plan, resolve         bool
	verbosity, flowPage   int
	noDesign              bool
	vr, at, schedule      string
	evaluatedAt           time.Time
	noLog                 bool
	strict                bool
	users, urlCategories  []string
	until                 string
	file, format, planOut string
}

func (f *checkFlags) queryOnlyFlag() string {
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
		Short: "核查访问申请经过的防火墙、命中策略及所需变更",
		Long: "默认使用最近采集的配置，输入源地址、目的地址和服务即可查询。用 firemon collect 更新配置，加 --live 可在本次查询时重新采集。\n\n" +
			"根据安全区域保护的网段、路由和接口定位防火墙，逐台核对地址转换，并按设备上的策略顺序判定访问结果。透明或混合部署可在清单中绑定区域网段，也可指定已知的入、出区域。\n\n" +
			"默认按设备列出命中的放通和拒绝策略，每条原文前标明实际命中的申请源、目的和服务。随后列出拟新增或修改的策略、风险及变更、回退命令。工单中还有待确认流量时，已独立验证的物理设备变更仍可导出，待确认范围单列。\n" +
			"只想知道策略通不通，用 --no-design 逐项查看源、目的和服务的当前判定。超过 64 对时按范围汇总，用 --flow-page 指定页码。加 -v 可展开区域、对象和策略字段，加 -vv 可追踪逐跳路径与 NAT。\n" +
			"退出码 0 表示无需变更，3 表示需要变更，4 表示路径、匹配条件或方案仍需核实，2 表示输入或参数错误，1 表示运行失败。",
		Example: "  # 用最近采集的配置核查 TCP/22\n" +
			"  firemon search --src 192.0.2.5 --dst 198.51.100.25 --service 22\n" +
			"  # 业务查询，逐项核对当前策略是否放通\n" +
			"  firemon search --no-design --src 192.0.2.5,192.0.2.8 --dst 198.51.100.25 --service 22\n" +
			"  # 按 CSV 顺序评估工单，审阅每台设备合并后的命令并导出方案\n" +
			"  firemon search --file tickets.csv --format markdown --plan-out ./plans",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 0 {
				return &usageError{fmt.Errorf("不接受位置参数 %q：请用 --src 源地址 --dst 目的地址 --service 服务", args)}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error { return o.runSearch(cmd, f) },
	}
	fl := cmd.Flags()
	fl.StringVar(&f.src, "src", "", "源 IP、CIDR 网段、地址范围或“IP 掩码”；多个地址可用逗号分隔")
	fl.StringVar(&f.dst, "dst", "", "目的 IP、网段、地址范围或域名；多个值可用逗号分隔")
	fl.StringVar(&f.service, "service", "", "目的服务，例如 8011（TCP 端口）、udp/53、tcp/8000-8010、https 或 app:ssh")
	fl.StringVar(&f.fromZone, "from-zone", "", "报文进入防火墙的安全区域")
	fl.StringVar(&f.toZone, "to-zone", "", "报文离开防火墙的安全区域")
	fl.StringVar(&f.vr, "virtual-router", "", "源端虚拟路由器（省略时按保护区域绑定或设备默认路由表定位）")
	fl.StringVar(&f.at, "at", "", "仅核查指定时刻的访问状态及时间计划，时刻用 RFC 3339 表示")
	fl.StringVar(&f.schedule, "schedule", "", "新建策略使用的已有时间计划")
	fl.StringVar(&f.file, "file", "", "批量工单：CSV 文件，每行 工单号,源,目的,服务[,源区域,目的区域,有效期,描述]，首行可为表头；按行评估，后续工单以此前已验证的变更为基础")
	fl.IntVar(&f.flowPage, "flow-page", 0, "逐对核对源目组合的页码，从 1 开始，每页最多 64 对；工单结论和变更方案涵盖整个请求")
	fl.StringVar(&f.planOut, "plan-out", "", "导出已验证的物理设备方案 JSON，整单可判定时另附 .order。云策略变更导出 .cloudplan、.fw 和回退脚本")
	fl.StringVar(&f.until, "until", "", "限时开通：新建策略到该时刻失效，如 2026-12-31（当天 23:59 止）或 2026-12-31T18:00")
	fl.BoolVar(&f.noLog, "no-log", false, "新建策略不开启日志（默认记录会话开始和结束）")
	fl.StringVar(&f.name, "name", "", "新建策略名称，例如工单号（默认按日期和序号生成）")
	fl.StringVar(&f.description, "description", "", "新建策略描述（默认由策略名生成）")
	fl.BoolVar(&f.noDesign, "no-design", false, "业务查询，逐项显示源、目的、服务和当前策略的通断结论")
	fl.BoolVar(&f.resolve, "resolve", false, "在线查询时解析域名，与采用 IP 的策略比对；仅支持在线设备或环境查询")
	fl.BoolVar(&f.strict, "strict", false, "按严格模式核查；对无法判定的匹配条件保留可能命中，不采用默认推断")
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

func (f *checkFlags) validateSearch(cmd *cobra.Command) error {
	if cmd.Flags().Changed("flow-page") && f.flowPage < 1 {
		return &usageError{errors.New("--flow-page 从 1 开始，请指定正整数页码")}
	}
	if f.file == "" && (f.src == "" || f.dst == "" || f.service == "") {
		return &usageError{errors.New("需要 --src 源地址、--dst 目的地址和 --service 服务")}
	}
	if f.file != "" {
		for _, flag := range []string{"src", "dst", "service", "name"} {
			if cmd.Flags().Changed(flag) {
				return &usageError{fmt.Errorf("--file 从 CSV 读取每单请求，请在工单行中填写 --%s 对应的值", flag)}
			}
		}
	}
	if cmd.Flags().Changed("at") {
		at, err := time.Parse(time.RFC3339, f.at)
		if err != nil {
			return &usageError{fmt.Errorf("--at %q 不是 RFC 3339 时刻，例如 2026-11-18T09:00:00+08:00", f.at)}
		}
		f.evaluatedAt, f.noDesign = at, true
	}
	f.plan = !f.noDesign
	if !f.plan {
		for _, flag := range []string{"plan-out", "name", "description", "no-log", "schedule", "until", "nat", "nat-ip", "nat-port", "egress"} {
			if cmd.Flags().Changed(flag) {
				return &usageError{fmt.Errorf("--%s 用于设计变更，%s 仅核查现有配置，请选择一种操作", flag, f.queryOnlyFlag())}
			}
		}
	}
	return nil
}

func (o *options) runSearch(cmd *cobra.Command, f checkFlags) error {
	if err := f.validateSearch(cmd); err != nil {
		return err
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
	f.format = o.format
	inv, platforms, fws, err := o.checkFleet(cmd)
	if err != nil {
		return err
	}
	inputs := intakeOptions(platforms, fws)
	if f.file != "" {
		return o.batch(cmd, f, f.format, inv, platforms, inputs)
	}
	a, err := o.answer(cmd, f, inv, platforms, fws, inputs)
	if err != nil {
		return err
	}
	if f.planOut != "" {
		for i := range a.rep.Firewalls {
			r := &a.rep.Firewalls[i]
			if len(r.Scripts) == 0 {
				continue
			}
			r.Artifact, err = o.exportPlan(cmd, f.planOut, reviewTarget(inv, platforms, r.Cluster), r.Plan)
			if err != nil {
				return err
			}
		}
		row := ticket{Line: 1, ID: f.name, Src: f.src, Dst: f.dst, Service: f.service, FromZone: f.fromZone, ToZone: f.toZone, Until: f.until, Description: f.description}
		if err := o.exportOrder(cmd, f.planOut, inv, platforms, []ticketResult{{Ticket: row, Report: &a.rep}}); err != nil {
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
	rep   searchReport
	plans []inventory.ClusterPlan
	trace inventory.Trace
}

// answer locates the request of f across inv, designs the changes it
// needs and builds the report, scripts attached.
func (o *options) answer(cmd *cobra.Command, f checkFlags, inv *inventory.Inventory, platforms map[string]bootstrap.Platform, fws map[string]*firemon.Firewall, inputs intake.Options) (answer, error) {
	if !f.plan && f.until != "" {
		return answer{}, &usageError{fmt.Errorf("工单有效期用于设计限时变更，%s 仅核查现状，请删除有效期或切换到设计模式", f.queryOnlyFlag())}
	}
	in, err := intake.Parse(f.src, f.dst, f.service, inputs)
	if err != nil {
		if f.file == "" || f.format == formatJSON {
			p := &printer{w: cmd.ErrOrStderr()}
			printNotes(p, in.Notes)
		}
		return answer{}, &usageError{err}
	}
	nat, err := f.nat.intent()
	if err != nil {
		return answer{}, &usageError{err}
	}
	scope := in.Scope()
	scope.FromZone, scope.ToZone, scope.VirtualRouter = f.fromZone, f.toZone, f.vr
	scope.Users, scope.URLCategories = f.users, f.urlCategories
	req := query.ForScope(scope)
	req.Strict, req.At = f.strict, f.evaluatedAt
	if f.resolve && len(in.DstDomains) > 0 {
		req.Resolved = dns.Resolver{}.Resolve(cmd.Context(), in.DstDomains)
	}
	var tr inventory.Trace
	located := req
	_, oneHost := req.Src.Single()
	self := nat == nil && oneHost && req.Src.Equal(req.Dst) && len(req.DstDomains) == 0
	if nat == nil && !self {
		tr, err = inv.Locate(req)
		if err != nil {
			return answer{}, err
		}
	}
	until, err := o.untilTime(f.until, fws, tr.Crossings)
	if err != nil {
		return answer{}, err
	}
	var plans []inventory.ClusterPlan
	intent := design.ForScope(scope)
	if f.plan && !self {
		intent.Schedule, intent.Until, intent.Strict = f.schedule, until, f.strict
		intent.Name, intent.Description, intent.NAT = f.name, f.description, nat
		intent.NoLog, intent.LogSetting = f.noLog, o.logSetting
		intent.Override = true // report the deciding deny the new rule precedes
		if nat == nil {
			plans, err = inv.PlanTraceContext(cmd.Context(), tr, intent)
		} else {
			// Publication is queried from its public side but designed from the real server.
			plans, err = inv.PlanContext(cmd.Context(), intent)
			if err != nil {
				return answer{}, err
			}
			tr, located, err = locatePublished(inv, req, *nat, plans)
		}
		if err != nil {
			return answer{}, err
		}
	}
	delivery, err := physicalDelivery(cmd.Context(), inv, located, tr, in, intent, plans, f.plan)
	if err != nil {
		return answer{}, err
	}
	return assembledAnswer(in, tr, fws, plans, delivery, f, located, platforms)
}

func assembledAnswer(in intake.Request, tr inventory.Trace, fws map[string]*firemon.Firewall, plans []inventory.ClusterPlan, delivery scopeDelivery, f checkFlags, located query.Request, platforms map[string]bootstrap.Platform) (answer, error) {
	rep := report.Build(in.Notes, tr, fws, withPlanDiagnostics(delivery.plans, plans))
	rep = withLocatedFlows(rep, tr, fws, in, located, f.flowPage)
	result := newSearchReport(rep, f.plan)
	applyScopeDisposition(&result, delivery)
	if err := attachScripts(&result.Report, platforms); err != nil {
		return answer{}, err
	}
	result.EvaluatedAt = located.At
	return answer{rep: result, plans: delivery.plans, trace: tr}, nil
}

// withLocatedFlows keeps individual address items for the requested server, or
// uses the public destination and port when that is the packet we traced.
func withLocatedFlows(rep report.Report, tr inventory.Trace, fws map[string]*firemon.Firewall, in intake.Request, located query.Request, page int) report.Report {
	dsts := in.DstItems
	if !located.Dst.Equal(in.Dst) {
		dsts = []traffic.AddressSet{located.Dst}
	}
	return rep.WithFlowMatrix(tr, fws, in.SrcItems, dsts, located.Service, page)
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
func attachScripts(rep *report.Report, platforms map[string]bootstrap.Platform) error {
	for i := range rep.Firewalls {
		f := &rep.Firewalls[i]
		if !f.Plan.Ready() {
			continue
		}
		script, err := platforms[f.Firewall].Render(f.Plan)
		if err != nil {
			return fmt.Errorf("%s 生成变更命令：%w", firewallLabel(*f), err)
		}
		f.Scripts = []design.Script{script}
	}
	return nil
}

// single reports an explicitly addressed device or local configuration.
func (o *options) single() bool {
	return o.file != "" || o.device.host != ""
}

// Only a physical fleet search can infer an offline archive as its source.
// runSearch dispatches explicit and discovered cloud targets before checkFleet.
func (o *options) canSearchArchive(cmd *cobra.Command) bool {
	return cmd.CommandPath() == "firemon search" && !o.cloudInput() && !o.single() &&
		!o.noSettings && !o.read.Live && o.fleetProfile() == nil && o.fixedSet == nil &&
		o.read.Environment == "" && o.snapshotID == "" &&
		!cmd.Flags().Changed("environment") && !cmd.Flags().Changed("snapshot")
}

// checkFleet builds the inventory for one addressed firewall or the selected fleet.
func (o *options) checkFleet(cmd *cobra.Command) (*inventory.Inventory, map[string]bootstrap.Platform, map[string]*firemon.Firewall, error) {
	fws := map[string]*firemon.Firewall{}
	if o.single() {
		loaded, p, err := o.load(cmd.Context())
		if err != nil {
			return nil, nil, nil, err
		}
		name := cmp.Or(loaded.Config.Hostname, "firewall")
		if o.evidence != nil && o.evidence.identity.Name != "" && o.inventoryFile != "" {
			name = o.evidence.identity.Name
		}
		host := cmp.Or(loaded.Host, o.device.host)
		name, zones, err := o.singleTopology(name, host)
		if err != nil {
			return nil, nil, nil, err
		}
		// The operator named the firewall: it answers for every address,
		// so no part of the request is set aside as not crossing it.
		everything := inventory.Protection{Firewall: name, Networks: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}}
		inv, err := inventory.New([]inventory.Member{{Name: name, Host: host, Evidence: loaded.Evidence, Firewall: loaded.Firewall, Naming: p.Naming, Capabilities: p.Capabilities}},
			inventory.Options{Now: o.deps.Now, Zones: zones, Protections: []inventory.Protection{everything}})
		fws[name] = loaded.Firewall
		return inv, map[string]bootstrap.Platform{name: p}, fws, err
	}
	inv, platforms, err := o.inventory(cmd)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, name := range inv.Clusters() {
		fws[name] = inv.Firewall(name)
	}
	return inv, platforms, fws, nil
}

// intakeOptions reads service and application names with the books of
// every platform in the fleet.
func intakeOptions(platforms map[string]bootstrap.Platform, fws map[string]*firemon.Firewall) intake.Options {
	books := make([]firemon.ServiceBook, 0, len(platforms))
	for _, p := range platforms {
		books = append(books, p.Services)
	}
	// Numeric ports and known services never consult application names.
	// A CSV batch shares this index: its designs only use known applications.
	applications := sync.OnceValue(func() map[string]bool {
		named := make(map[string]bool)
		for _, p := range platforms {
			for name := range p.Applications {
				named[strings.ToLower(name)] = true
			}
		}
		for _, fw := range fws {
			if fw == nil {
				continue
			}
			for _, r := range fw.Rules() {
				for _, a := range r.Spec().Applications() {
					named[strings.ToLower(a)] = true
				}
			}
		}
		return named
	})
	return intake.Options{ServiceBooks: books, IsApplication: func(name string) bool {
		return applications()[strings.ToLower(name)]
	}}
}

func inputPrinter(cmd *cobra.Command, jsonOutput bool) *printer {
	if jsonOutput {
		return &printer{w: cmd.ErrOrStderr()}
	}
	return &printer{w: cmd.OutOrStdout()}
}

func printNotes(p *printer, notes []intake.Note) {
	for _, n := range notes {
		line := "  " + text(fieldText, n.Field, string(n.Field)) + " " + n.Input + "：" + text(noteText, n.Code, n.Code.String())
		if n.Result != "" && !n.Skipped() {
			line += " → " + n.Result
		}
		p.f("%s\n", line)
	}
}

func printPath(p *printer, path report.Path) {
	target := ""
	if path.Domain != "" {
		target += " 域名 " + path.Domain
	}
	if path.Application != "" {
		target += " 应用 " + path.Application
	}
	if path.VirtualRouter != "" {
		target += " 虚拟路由 " + path.VirtualRouter
		if path.EgressVirtualRouter != "" && path.EgressVirtualRouter != path.VirtualRouter {
			target += " → " + path.EgressVirtualRouter
		}
	}
	p.f("  路径 %s → %s%s：%s\n", zoneIface(path.From, path.Ingress), zoneIface(path.To, path.Egress), target, text(verdictText, path.Verdict, path.Verdict.String()))
	if path.PolicyRoute != "" {
		p.f("    策略路由 %s 选择出口\n", path.PolicyRoute)
	}
	for _, c := range path.Conditions {
		p.f("    前提：%s\n", conditionText(c))
	}
	if len(path.AppPorts) > 0 {
		var apps []string
		for _, a := range path.AppPorts {
			for _, n := range a.Applications {
				if !slices.Contains(apps, n) {
					apps = append(apps, n)
				}
			}
		}
		shown := apps[:min(len(apps), 8)]
		more := ""
		if len(apps) > len(shown) {
			more = " 等"
		}
		p.f("    %d 条 application-default 策略（%s%s）的已知默认端口排除了本次请求中的部分服务\n",
			len(path.AppPorts), strings.Join(shown, "、"), more)
	}
	for _, ref := range path.NATSkipped {
		p.f("    已跳过禁用的 NAT 规则 %s\n", ref.ID())
	}
	for _, n := range path.NAT {
		if n.Uncertain {
			p.f("    NAT %s 可能生效，无法判定\n", n.Rule)
			continue
		}
		order := ""
		if n.Position > 0 {
			order = fmt.Sprintf("（第 %d 条，按顺序首条命中）", n.Position)
		}
		if n.Exempt {
			p.f("    NAT 豁免 %s%s：%s\n", n.Rule, order, orDash(n.Traffic))
			continue
		}
		kind := text(natSideText, n.Side, n.Side.String())
		if n.Static {
			kind += "（静态映射）"
		}
		p.f("    %s %s%s：%s → %s\n", kind, n.Rule, order, orDash(n.Traffic), n.Translated)
	}
}

// haNote identifies the peers whose synchronization the operator must verify.
func haNote(devices []inventory.Device, on string) string {
	var others []string
	for _, d := range devices {
		if d.Name != on {
			others = append(others, d.Label())
		}
	}
	if len(others) == 0 {
		return ""
	}
	return "，变更后核对 HA 对端 " + strings.Join(others, "、") + " 的同步状态"
}

// conditionText renders a path condition.
func conditionText(c query.Condition) string {
	if c.Matches {
		return "策略路由 " + c.PolicyRoute + " 命中（含无法离线判定的条件，如用户组）"
	}
	return "策略路由 " + c.PolicyRoute + " 不命中"
}

func zoneIface(zone, iface string) string {
	if iface == "" {
		return orDash(zone)
	}
	return orDash(zone) + "(" + iface + ")"
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// natReview names the publication input or device evidence still needed.
func natReview(n *design.NATOutcome) string {
	if n == nil {
		return ""
	}
	switch n.Status {
	case design.NATStatusNeedsAddress:
		return cmp.Or(zhReason(n.Reason), "NAT 发布缺少公网地址") + "，请用 --nat-ip 指定"
	case design.NATStatusConflict:
		detail := cmp.Or(zhReason(n.Reason), "NAT 映射冲突")
		if len(n.Existing) > 0 {
			return "NAT 规则 " + strings.Join(n.Existing, "、") + "：" + detail + "，请核对 --nat-ip 或 --nat-port"
		}
		return detail + "，请核对双向转换的地址和首条命中规则"
	case design.NATStatusIndeterminate:
		return "请核对 NAT 规则及转发路径：" + zhReason(n.Reason)
	case design.NATStatusAdded, design.NATStatusSatisfied, design.NATStatusUnset:
	}
	return ""
}

// printNATOutcome writes the NAT part of a plan.
func printNATOutcome(p *printer, n *design.NATOutcome) {
	if n != nil {
		p.f("  NAT 设计：%s\n", natOutcomeText(n))
	}
}

func natOutcomeText(n *design.NATOutcome) string {
	if why := natReview(n); why != "" {
		return why
	}
	line := text(natStatusText, n.Status, n.Status.String())
	switch {
	case len(n.Existing) > 0:
		line += "，已由 NAT 规则 " + strings.Join(n.Existing, ",") + " 按顺序首条命中完成"
	case n.Rule != "":
		line += "，新增规则 " + n.Rule
		if n.Before != "" {
			line += "，放在规则 " + n.Before + " 之前（NAT 按顺序匹配，越靠前越优先）"
		} else {
			line += "，放在列表末尾"
		}
	}
	if n.Address != "" {
		line += "，地址 " + n.Address
	}
	if n.Interface != "" {
		line += "，使用 " + n.Interface + " 接口地址"
	}
	if n.Reused {
		line += "（复用已有 NAT 地址）"
	}
	if n.Reason != "" {
		line += "：" + zhReason(n.Reason)
	}
	return line
}

// locatePublished locates the request as clients send it: to the published
// address when destination or static NAT already maps it, else to the
// server itself (an unpublished address ends at the firewall).
func locatePublished(inv *inventory.Inventory, req query.Request, nat design.NATIntent, plans []inventory.ClusterPlan) (inventory.Trace, query.Request, error) {
	address := nat.Address
	if !address.IsValid() && nat.Mode != design.NATModeSource {
		address = reusedPublication(plans)
	}
	if nat.Mode != design.NATModeSource && address.IsValid() {
		pub := req
		svc, err := design.PublishedService(req.Service, nat.Port)
		if err != nil {
			return inventory.Trace{}, req, &usageError{err}
		}
		pub.Dst, pub.Service = traffic.NewAddressSet(netip.PrefixFrom(address, address.BitLen())), svc
		if tr, err := inv.Locate(pub); err != nil || len(tr.Crossings) > 0 {
			return tr, pub, err
		}
	}
	tr, err := inv.Locate(req)
	return tr, req, err
}

// reusedPublication returns the public address the plans agree to reuse.
func reusedPublication(plans []inventory.ClusterPlan) netip.Addr {
	var addr netip.Addr
	for _, cp := range plans {
		p := cp.Plan
		if p == nil || p.NAT == nil || !p.NAT.Reused {
			continue
		}
		a, err := netip.ParseAddr(p.NAT.Address)
		if err != nil || (addr.IsValid() && a != addr) {
			return netip.Addr{}
		}
		addr = a
	}
	return addr
}
