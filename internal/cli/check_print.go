package cli

import (
	"cmp"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/report"
)

// reportView is what printing the check report needs besides the report.
type reportView struct {
	objects         *ruleObjectSet
	dependsOn       []string
	markdown        bool
	access          bool // current-policy view
	suppressScripts bool // batch prints commands in device order
	partial         bool // display the qualified scopes of a ticket requiring review
	// detail (-v) adds policy evidence and referenced objects.
	// verbose (-vv) adds hop-by-hop decisions, NAT paths and candidates.
	detail  bool
	verbose bool
	single  bool // one explicitly addressed firewall
	flows   bool // the flow table lists the deciding rules
}

// printReport writes detailed evidence for the physical search views.
func printReport(w io.Writer, result searchReport, v reportView) error {
	rep := result.displayedReport()
	p := &printer{w: w}
	v.flows = flowTable(rep) || v.access || v.verbose && len(rep.Flows) > 0
	p.f("结论：%s\n", v.summary(result))
	v.partial = result.NeedsReview
	for _, line := range publicationLines(rep.Flows) {
		p.f("%s\n", line)
	}
	printPremises(p, rep, deviceLabels(rep), v.verbose)
	if v.verbose && len(rep.Notes) > 0 {
		p.f("\n输入说明：\n")
		printNotes(p, rep.Notes)
	} else if warn := warningNotes(rep.Notes); len(warn) > 0 {
		p.f("\n输入提示：\n")
		printNotes(p, warn)
	}
	if msg := excludedText(rep.Excluded); msg != "" {
		p.f("%s\n", cut(msg, v.verbose))
	}
	if !v.verbose && (rep.FlowMatrix == nil || rep.FlowMatrix.Page == 0) {
		for _, in := range rep.Inside {
			p.f("不经过防火墙：%s（两端都在 %s 的 %s 一侧）\n", in.Traffic, in.Cluster, in.Zone)
		}
	}
	for _, name := range rep.ZonesNeeded {
		p.f("提示：%s\n", zonesHint(name, rep, v.single))
	}
	for _, gap := range rep.UnlocatedDomains {
		p.f("%s\n", domainGapText(gap))
	}
	for _, a := range rep.Ambiguous {
		p.f("%s\n", cut("归属不唯一（多个防火墙同等声明，均已检查）："+a, v.verbose))
	}
	if !v.access {
		printPendingScopes(p, rep)
	}
	if v.verbose {
		printZonePairs(p, rep)
		printFlowTable(p, rep)
	} else if v.flows {
		printAccessRows(p, rep, false)
	}
	for _, f := range rep.Firewalls {
		printFirewall(p, f, v)
	}
	return p.err
}

func excludedText(excluded report.Excluded) string {
	if excluded.Src == "" && excluded.Dst == "" {
		return ""
	}
	return fmt.Sprintf("受保护网段未覆盖：源 %s  目的 %s。请核对设备清单中的区域和网段", orDash(excluded.Src), orDash(excluded.Dst))
}

func domainGapText(gap inventory.DomainGap) string {
	name := gap.Domain
	if !gap.Addresses.IsEmpty() {
		name += "（" + gap.Addresses.String() + "）"
	}
	service := cmp.Or(gap.Application, gap.Service.String())
	return fmt.Sprintf("未定位到防火墙的域名流量：%s → %s，服务 %s", gap.Src, name, service)
}

// zonesHint says why the zone of the far end on a transparent (layer 2)
// firewall is unknown and how to give it.
func zonesHint(name string, rep report.Report, single bool) string {
	domains := slices.ContainsFunc(rep.Notes, func(n intake.Note) bool { return n.Code == intake.CodeDomain })
	switch {
	case domains:
		return name + " 的路径涉及透明转发。目的域名所属安全区域待核实，可用 --resolve 解析地址或指定 --from-zone 和 --to-zone"
	case single:
		return name + " 的路径涉及透明转发。请指定 --from-zone 和 --to-zone，或在设备清单中为两侧区域绑定网段"
	default:
		return name + " 的透明转发路径缺少区域依据。请在设备清单的 protected 中绑定区域与网段，或指定 --from-zone 和 --to-zone"
	}
}

func printFirewall(p *printer, f report.Firewall, v reportView) {
	verdict := firewallVerdict(f)
	if v.flows {
		verdict = flowVerdict(f)
	}
	if v.markdown {
		p.f("\n### %s\n\n%s  \n", mdText(firewallLabel(f)), mdText(verdict))
	} else {
		p.f("\n■ %s：%s\n", firewallLabel(f), verdict)
	}
	printDeviceWorkflow(p, f, v)
}

func printFirewallDetails(p *printer, f report.Firewall, v reportView) {
	if line := configurationEvidence(report.Device(f).Evidence); line != "" {
		p.f("  配置依据：%s\n", line)
	}
	if line := haLine(f); line != "" {
		p.f("  %s\n", line)
	}
	if line := basisLine(f.Basis); line != "" {
		p.f("  命中依据：%s\n", cut(line, v.verbose))
	}
	for _, conflict := range f.ZoneConflicts {
		p.f("  %s\n", zoneConflictText(conflict))
	}
	if v.verbose {
		p.f("  成员：%s（%s）\n", strings.Join(f.Members, "、"), text(ownershipText, f.Ownership, f.Ownership.String()))
		for _, path := range f.Paths {
			printPath(p, path)
		}
	}
	if !v.verbose {
		printNATSummary(p, f.Paths)
	}
	if !v.flows {
		printFlows(p, f)
	}
	if f.Unrouted != "" {
		p.f("  无路由（会被丢弃）的目的：%s\n", f.Unrouted)
	}
	printUndecided(p, f)
	if f.ForwardingIssue != "" {
		p.f("  转发路径待核实：%s\n", f.ForwardingIssue)
	} else if f.Incomplete {
		p.f("  评估超出预算被截断，结论只覆盖已评估的部分\n")
	}
	if v.verbose {
		printCandidates(p, f.Candidates)
	}
}

// firewallVerdict is the verdict with its reason: what blocks the request
// when nothing permits it.
func firewallVerdict(f report.Firewall) string {
	if p := f.Plan; p != nil && p.NAT != nil {
		if why := natReview(p.NAT); why != "" {
			return "需确认 NAT：" + why
		}
		if p.NAT.Status == design.NATStatusAdded && p.Ready() {
			if len(f.Planned) > 0 {
				return "需要新增 NAT 规则并调整访问策略"
			}
			return "需要新增 NAT 规则"
		}
	}
	if (f.Status == report.StatusIndeterminate || undecided(f)) && settledByPlan(f) && len(f.Plan.Changes) > 0 {
		return "存在无法离线判定的部分，由已验证的方案确保放通"
	}
	verdict := text(statusText, f.Status, f.Status.String())
	switch f.Status {
	case report.StatusBlocked:
		ids := make([]string, len(f.Blocked))
		for i, h := range f.Blocked {
			ids[i] = h.Rule
		}
		return "当前被策略 " + strings.Join(ids, "、") + " 拒绝"
	case report.StatusNeedNew:
		return "没有匹配的放通策略，默认拒绝"
	case report.StatusUnset, report.StatusFullMatch, report.StatusPartialMatch, report.StatusIndeterminate:
	}
	return verdict
}

// printFlows lists the request flow by flow: what is permitted and by
// which rule, what a rule denies, and what nothing permits.
func printFlows(p *printer, f report.Firewall) {
	rule := func(mark, what string, h report.Hit) {
		d, ok := ruleDetail(f.Rules, h.Rule)
		position := ""
		if ok {
			position = "（第 " + itoa(d.Position) + " 条）"
		}
		p.f("  %s  %s\n", mark, trafficText(h.Traffic))
		p.f("      %s：%s%s\n", what, hitLabel(h.Rule, h.Name), position)
	}
	// First match: the rules in the order the firewall tries them.
	byPosition := func(hits []report.Hit) []report.Hit {
		out := slices.Clone(hits)
		slices.SortStableFunc(out, func(a, b report.Hit) int {
			da, _ := ruleDetail(f.Rules, a.Rule)
			db, _ := ruleDetail(f.Rules, b.Rule)
			return da.Position - db.Position
		})
		return out
	}
	for _, h := range byPosition(f.Permitted) {
		rule("✓ 已放通", "放通策略", h)
	}
	for _, h := range byPosition(f.Blocked) {
		rule("✗ 被拒绝", "拒绝策略", h)
	}
	if f.Defaulted != "" {
		p.f("  ✗ 无放通策略  %s\n      没有策略放通，默认拒绝\n", trafficText(f.Defaulted))
	}
}

// partOf is the report's summary of traffic in many pieces.
var partOf = regexp.MustCompile(`part of (.+?) \((\d+) pieces\)`)

// trafficText writes a traffic description in Chinese.
func trafficText(s string) string {
	parts := strings.Split(s, "; ")
	for i, part := range parts {
		parts[i] = anyTraffic(protocolNumbers(part))
	}
	return partOf.ReplaceAllString(strings.Join(parts, "; "), "$1 中的部分流量（共 $2 段，-v 或 --json 查看命中策略的定义）")
}

// protocolNumbers writes the protocols without a name in the service of
// "src -> dst service" as ip/N, the form the input takes ("47" alone
// reads as a port).
func protocolNumbers(part string) string {
	i := strings.LastIndexByte(part, ' ')
	if i < 0 || !strings.Contains(part, " -> ") {
		return part
	}
	items := strings.Split(part[i+1:], ",")
	for j, item := range items {
		if item != "" && strings.Trim(item, "0123456789") == "" {
			items[j] = "ip/" + item
		}
	}
	return part[:i+1] + strings.Join(items, ",")
}

// timeBound describes when a rule is in force, for a rule bound to a
// schedule or a validity period; empty for a permanent rule.
func timeBound(d report.RuleDetail) string {
	var parts []string
	if d.Schedule != nil {
		parts = append(parts, "时间计划 "+ruleReference(*d.Schedule))
	}
	if d.Window != "" {
		w := strings.NewReplacer("until ", "至 ", "from ", "自 ", " ~ ", " 至 ").Replace(d.Window)
		parts = append(parts, "有效期 "+w)
	}
	return strings.Join(parts, "，")
}

func ruleDetail(rules []report.RuleDetail, id string) (report.RuleDetail, bool) {
	i := slices.IndexFunc(rules, func(r report.RuleDetail) bool { return r.Rule == id })
	if i < 0 {
		return report.RuleDetail{}, false
	}
	return rules[i], true
}

// printUndecided says which rules keep part of the request undecided and
// what decides it if they do not match.
func printUndecided(p *printer, f report.Firewall) {
	if len(f.Undecided) == 0 {
		return
	}
	names := make([]string, 0, len(f.Undecided))
	for _, h := range f.Undecided {
		kinds := make([]string, len(h.Reasons))
		for i, k := range h.Reasons {
			kinds[i] = text(issueKindText, k, k)
		}
		names = append(names, hitLabel(h.Rule, h.Name)+"（"+actionWord(h.Action)+"，"+strings.Join(kinds, "、")+"）")
	}
	p.f("  需确认：%s\n", cut(trafficText(f.UndecidedTraffic), false))
	p.f("    可能先命中并改变结论：%s\n", strings.Join(names, "，"))
	for _, h := range f.Otherwise {
		outcome := "拒绝"
		if h.Final == query.OutcomePermit {
			outcome = "放通"
		}
		p.f("    若都不命中：由%s%s\n", hitLabel(h.Rule, h.Name), outcome)
	}
}

// printCandidates lists existing rules that could carry the request.
func printCandidates(p *printer, cs []report.Candidate) {
	for _, c := range cs {
		mark := "候选"
		if c.Recommended {
			mark = "推荐修改"
		}
		reasons := make([]string, len(c.Reasons))
		for i, r := range c.Reasons {
			reasons[i] = text(reasonText, r, string(r))
		}
		state := "尚未验证"
		if c.Recommended {
			state = "已验证"
		}
		if c.Cost != nil {
			reasons = append(reasons, fmt.Sprintf("变更成本 %d", *c.Cost))
		}
		reasons = append(reasons, cmp.Or(c.ProofError, state))
		p.f("  %s %s：源%s，目的%s，服务%s；%s\n", mark, hitLabel(c.Rule, c.Name), text(relationText, c.Src, c.Src.String()),
			text(relationText, c.Dst, c.Dst.String()), text(relationText, c.Service, c.Service.String()), strings.Join(reasons, "；"))
	}
}

// printAction says what to do on the firewall: nothing, the verified
// commands, or what to confirm first.
func printAction(p *printer, f report.Firewall, v reportView) {
	plan := f.Plan
	if f.Status == report.StatusFullMatch && !plan.Ready() {
		if why := firewallReview(f, plan != nil); why != "" {
			p.f("  处置：需确认。%s\n", why)
		} else {
			p.f("  处置：无需变更\n")
		}
		return
	}
	if plan == nil {
		if v.partial {
			p.f("  处置：请先核实待确认范围。\n")
		} else if f.Status == report.StatusIndeterminate {
			p.f("  处置：先确认上述策略是否命中\n")
		} else {
			p.f("  处置：缺少已验证的变更方案\n")
		}
		return
	}
	printPlanNotes(p, plan, v.verbose)
	if !plan.Ready() {
		if plan.VerifyError != "" {
			p.f("  处置：需确认，方案验证未通过（%s）\n", zhReason(plan.VerifyError))
		}
		return
	}
	p.f("  处置：%s，目标设备 %s%s（已验证只放通本次请求）\n", actionSummary(plan), firewallLabel(f), haNote(f.Devices, f.Firewall))
	v.printChanges(p, f.Planned, plan.Changes)
	printRisks(p, f.Risks)
	if v.verbose {
		printRejected(p, f, f.Planned)
	}
	if f.Artifact != "" {
		p.f("    方案文件 %s\n", f.Artifact)
	}
}

// printChanges numbers the changes of a plan: the rules it adds or
// modifies in full, then the other changes worth a line (all with -v).
func (v reportView) printChanges(p *printer, planned []report.PlannedRule, changes []design.Change) {
	n := 0
	for _, pr := range planned {
		n++
		v.printPlannedRule(p, n, pr)
	}
	for _, c := range changes {
		_, rule := c.(design.AddRule)
		_, ext := c.(design.ExtendRule)
		if (rule || ext) && len(planned) > 0 {
			continue // written in full above
		}
		if line := ruleChangeText(c); line != "" || v.verbose {
			n++
			p.f("    %d. %s\n", n, cmp.Or(line, changeText(c)))
		}
	}
}

// printPlanNotes writes the NAT outcome, what could not be designed and
// the planner's warnings; the notes about application rules are detail.
func printPlanNotes(p *printer, plan *design.Plan, verbose bool) {
	printNATOutcome(p, plan.NAT)
	for _, c := range plan.Conflicts {
		p.f("  设计冲突：策略 %s 拒绝 %s（%s → %s）\n", c.RuleID, c.Text, c.From, c.To)
	}
	for _, u := range plan.Unknown {
		p.f("  无法设计：%s\n", planNote(u))
	}
	for _, w := range plan.Warnings {
		if verbose {
			p.f("  注意：%s\n", planNote(w))
		}
	}
}

// passedDenies names deny rules that an access change can override.
func passedDenies(plan *design.Plan, fw *firemon.Firewall) []string {
	out := slices.Clone(plan.Bypassed)
	for _, c := range plan.Changes {
		add, ok := c.(design.AddRule)
		if !ok || add.Rule.Action != firemon.ActionPermit || add.Before == "" || fw == nil {
			continue
		}
		if r, ok := fw.Rule(add.Before); ok && r.Action() == firemon.ActionDeny && !slices.Contains(out, add.Before) {
			out = append(out, add.Before)
		}
	}
	return out
}

// hitLabel names a rule as "策略 ID 名称", or the default action.
func hitLabel(id, name string) string {
	if id == "(default)" || id == "" {
		return "默认动作"
	}
	if name == "" || name == id {
		return "策略 " + id
	}
	return "策略 " + id + " " + name
}

func actionWord(a firemon.Action) string {
	switch a {
	case firemon.ActionPermit:
		return "命中则放通"
	case firemon.ActionDeny:
		return "命中则拦截"
	case firemon.ActionUnset:
		return "动作未知"
	default:
		return "动作未知"
	}
}

// logText says what a rule logs.
func logText(l firemon.Logging) string {
	var parts []string
	if l.Start {
		parts = append(parts, "会话开始")
	}
	if l.End {
		parts = append(parts, "会话结束")
	}
	if l.Deny {
		parts = append(parts, "拒绝")
	}
	if len(parts) == 0 {
		return "未开启日志"
	}
	out := "日志 " + strings.Join(parts, "+")
	if l.Forward != "" {
		out += "（转发配置 " + l.Forward + "）"
	}
	return out
}

// printExistingRules shows each configured rule once per device, even when
// several flows match. A possible or fallback match is labelled as such.
func printExistingRules(p *printer, f report.Firewall, v reportView) {
	seen := make(map[string]bool)
	show := func(role string, r *report.RuleDetail) {
		if r == nil || seen[r.Rule] {
			return
		}
		seen[r.Rule] = true
		printCurrentRule(p, role, *r, v)
	}
	for _, r := range f.Rules {
		var roles []string
		for _, set := range []struct {
			label string
			hits  []report.Hit
		}{
			{"命中放通策略", f.Permitted}, {"命中拒绝策略", f.Blocked},
			{"可能命中，需确认", f.Undecided}, {"未决条件不匹配时的后续策略", f.Otherwise},
		} {
			if slices.ContainsFunc(set.hits, func(h report.Hit) bool { return h.Rule == r.Rule }) {
				roles = append(roles, set.label)
			}
		}
		show(cmp.Or(strings.Join(roles, "、"), "现有策略"), &r)
	}
	for _, pr := range f.Planned {
		show("拟修改策略（修改前）", pr.Original)
		show("插入位置参照策略（原配置）", pr.Anchor)
	}
}

func printCurrentRule(p *printer, role string, r report.RuleDetail, v reportView) {
	title, indent := currentRuleTitle(role, r), "  "
	if v.detail {
		deviceProse(p, v.markdown, func(out *printer) {
			v.objects.printBefore(out, "  ", r, false)
			out.f("\n  %s\n", role)
			printRuleDetail(out, r)
		})
		title, indent = "配置原文 · "+hitLabel(r.Rule, r.Name), "    "
	}
	v.nativeHeading(p, indent, title)
	v.matchedRequests(p, indent, r.MatchedRequests)
	if len(r.ConfigLines) > 0 {
		v.nativeLines(p, indent, r.ConfigLines)
		return
	}
	deviceProse(p, v.markdown, func(out *printer) {
		msg := "快照未记录该策略的设备原文"
		if len(v.dependsOn) > 0 {
			msg = "按前置工单模拟，现场快照中无此版本的策略原文"
		}
		if !v.detail {
			msg += "，可用 -v 查看解析字段"
		}
		out.f("    %s。\n", msg)
	})
}

func currentRuleTitle(role string, r report.RuleDetail) string {
	position := "第 " + itoa(r.Position) + " 条"
	if role != "命中放通策略" && role != "命中拒绝策略" {
		position += "，" + actionWord(r.Action)
	}
	if r.Schedule != nil || r.Window != "" {
		position += "，限时策略"
	}
	if r.Disabled {
		position += "，已禁用"
	} else if r.Incomplete != "" {
		position += "，配置不完整"
	}
	return role + " · " + strings.TrimPrefix(hitLabel(r.Rule, r.Name), "策略 ") + "（" + position + "）"
}

func printRuleDetail(p *printer, r report.RuleDetail) {
	p.f("    ID：%s  名称：%s  顺序：第 %d 条\n", r.Rule, cmp.Or(r.Name, "未命名"), r.Position)
	printRuleFields(p, "      ", r)
}

func ruleZones(r report.RuleDetail) string {
	zones := zoneList(r.From) + " → " + zoneList(r.To)
	switch r.Scope {
	case firemon.ZoneScopeAny:
	case firemon.ZoneScopeInter:
		zones += "（仅跨区域）"
	case firemon.ZoneScopeIntra:
		zones += "（仅同区域）"
	}
	return zones
}

// printRuleFields keeps current and proposed access criteria in the same order.
func printRuleFields(p *printer, indent string, r report.RuleDetail) {
	state := "已启用"
	switch {
	case r.Disabled:
		state = "已禁用"
	case r.Incomplete != "":
		state = "配置不完整，设备忽略"
	}
	p.f("%s动作：%s（%s）\n", indent, actionName(r.Action), state)
	p.f("%s区域：%s\n", indent, ruleZones(r))
	p.f("%s源地址：%s\n", indent, ruleReferences(r.Source, r.NegateSource))
	p.f("%s目的地址：%s\n", indent, ruleReferences(r.Destination, r.NegateDest))
	p.f("%s服务：%s  应用：%s\n", indent, ruleReferences(r.Services, false), cmp.Or(strings.Join(r.Applications, "、"), "任意"))
	printRuleConditions(p, indent, r)
	when := timeBound(r)
	if when != "" {
		when += "（限时策略）"
	}
	p.f("%s时间：%s  日志：%s\n", indent, cmp.Or(when, "永久"), strings.TrimPrefix(logText(r.Log), "日志 "))
	if len(r.Inspection) > 0 {
		p.f("%s安全检查：%s\n", indent, strings.Join(r.Inspection, "、"))
	}
	if r.Description != "" {
		p.f("%s描述：%s\n", indent, r.Description)
	}
}

func printRuleConditions(p *printer, indent string, r report.RuleDetail) {
	for _, cond := range r.Conditions {
		label := map[firemon.ConditionKind]string{firemon.ConditionUser: "用户", firemon.ConditionURLCategory: "URL 分类", firemon.ConditionDomain: "域名"}[cond.Kind]
		value := cmp.Or(cond.Raw, strings.Join(cond.Values, "、"), "未知")
		if raw, ok := strings.CutPrefix(value, "unrecognized "); ok {
			label, value = "未识别的匹配条件", raw
		}
		p.f("%s%s：%s\n", indent, cmp.Or(label, "附加匹配条件"), value)
	}
}

func zoneList(zs []string) string {
	if len(zs) == 0 {
		return "任意"
	}
	return strings.Join(zs, "、")
}

func appsBrief(apps []string) string {
	if len(apps) == 0 {
		return ""
	}
	return "；应用 " + strings.Join(apps, "、")
}

// basisLine says why the request reaches the firewall: which end falls
// in which protected zone and networks.
func basisLine(bs []report.Basis) string {
	parts := make([]string, 0, len(bs))
	for _, b := range bs {
		if !slices.ContainsFunc(b.Networks, func(n string) bool { return n != "0.0.0.0/0" && n != "::/0" }) {
			continue // a firewall named on the command line answers for every address
		}
		end := "目的"
		if b.Source {
			end = "源"
		}
		where := ""
		switch b.Ownership {
		case inventory.OwnershipDeclared:
			where = "受保护网段 " + strings.Join(b.Networks, "、")
			if b.Zone != "" {
				where = "受保护区域 " + b.Zone + "（" + strings.Join(b.Networks, "、") + "）"
			}
		case inventory.OwnershipDerived:
			where = "本墙路由覆盖的网段 " + strings.Join(b.Networks, "、")
		case inventory.OwnershipTransit, inventory.OwnershipZones, inventory.OwnershipUnset:
			continue
		}
		if b.VirtualRouter != "" {
			where += "（虚拟路由 " + b.VirtualRouter + "）"
		}
		parts = append(parts, end+" "+b.Addresses+" 属于"+where)
	}
	return strings.Join(parts, "；")
}

// printNATSummary writes the translations the request goes through: they
// change which rules match it. Paths in -v show the rest.
func printNATSummary(p *printer, paths []report.Path) {
	// One line per translation: the paths of one request (one per
	// application or zone pair) often share it.
	type line struct {
		key, text string
		parts     int
	}
	var lines []line
	for _, path := range paths {
		for _, n := range path.NAT {
			key := n.Rule + "|" + n.Side.String() + "|" + n.Translated
			desc := "NAT 规则 " + n.Rule + " 可能生效，无法离线判定"
			if n.Uncertain {
				desc += "（" + n.Traffic + "）"
				key += "|" + n.Traffic
			} else {
				order := ""
				if n.Position > 0 {
					order = "（第 " + itoa(n.Position) + " 条）"
				}
				if n.Exempt {
					key += "|exempt|" + n.Traffic
					desc = "NAT 豁免 " + n.Rule + order + "：" + n.Traffic
				} else {
					desc = text(natSideText, n.Side, n.Side.String()) + " " + n.Rule + order + "：" + cmp.Or(n.Traffic, "-") + " → " + n.Translated
				}
			}
			if i := slices.IndexFunc(lines, func(l line) bool { return l.key == key }); i >= 0 {
				lines[i].parts++
				continue
			}
			lines = append(lines, line{key: key, text: desc, parts: 1})
		}
	}
	for _, l := range lines {
		more := ""
		if l.parts > 1 {
			more = "（同一规则另命中 " + itoa(l.parts-1) + " 段流量）"
		}
		p.f("  %s%s\n", cut(l.text, false), more)
	}
}

// actionSummary says in a few words what the plan changes.
func actionSummary(plan *design.Plan) string {
	var added, extended, nat int
	for _, c := range plan.Changes {
		switch c.(type) {
		case design.AddRule:
			added++
		case design.ExtendRule:
			extended++
		case design.AddNAT, design.AddStaticNAT:
			nat++
		}
	}
	var parts []string
	if added > 0 {
		parts = append(parts, "新增 "+itoa(added)+" 条策略")
	}
	if extended > 0 {
		parts = append(parts, "修改 "+itoa(extended)+" 条已有策略")
	}
	if nat > 0 {
		parts = append(parts, "新增 "+itoa(nat)+" 条 NAT")
	}
	return cmp.Or(strings.Join(parts, "，"), "变更")
}

// ruleChangeText describes a change to the rules in one line, with what
// the rule matches; object changes are left to the commands.
func ruleChangeText(c design.Change) string {
	switch x := c.(type) {
	case design.AddRule:
		r := x.Rule
		names := func(refs []firemon.AddressRef) string {
			out := make([]string, 0, len(refs))
			for _, a := range refs {
				out = append(out, cmp.Or(a.Name, a.String()))
			}
			return cmp.Or(strings.Join(out, "、"), "任意")
		}
		services := r.Services
		if r.DefaultPorts {
			services = append(slices.Clone(services), "application-default")
		}
		return changeText(c) + "：" + zoneList(r.From) + " → " + zoneList(r.To) + "，源 " + names(r.Source) + "，目的 " + names(r.Destination) +
			"，服务 " + cmp.Or(strings.Join(services, "、"), "任意") + appsBrief(r.Applications())
	case design.ExtendRule, design.AddNAT, design.AddStaticNAT:
		return changeText(c)
	default:
		return ""
	}
}

func zoneConflictText(c report.ZoneConflict) string {
	end := "目的"
	if c.Source {
		end = "源"
	}
	prefix := "需确认 " + trafficText(c.Traffic) + "：" + end
	switch {
	case c.UnselectedVR:
		return prefix + "地址在非默认虚拟路由 " + c.VirtualRouter + " 中有归属依据，请在设备清单中绑定受保护网段和虚拟路由，或用 --virtual-router 确认查询范围"
	case c.UnknownZone:
		return prefix + "区域 " + c.BoundZone + " 在设备配置中不存在"
	case c.OtherVirtualRouter != "":
		return prefix + "网段同时归属虚拟路由 " + c.VirtualRouter + " 和 " + c.OtherVirtualRouter
	case c.OtherBoundZone != "":
		return prefix + "网段在虚拟路由 " + c.VirtualRouter + " 等权绑定到 " + c.BoundZone + " 和 " + c.OtherBoundZone
	default:
		return prefix + "区域绑定为 " + c.BoundZone + "，虚拟路由 " + c.VirtualRouter + " 经 " + c.Interface + " 指向 " + c.RouteZone
	}
}
