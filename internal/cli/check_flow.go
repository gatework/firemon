package cli

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
)

// flowStatusText names a flow's answer.
var flowStatusText = map[access.FlowStatus]string{
	access.FlowAllowed:       "已放通",
	access.FlowNoFirewall:    "同侧，无需策略",
	access.FlowNeedChange:    "未放通",
	access.FlowIndeterminate: "需确认",
	access.FlowUnlocated:     "需确认（未定位到防火墙）",
}

// publicationLines names the client-facing request and its real server once.
func publicationLines(flows []access.Flow) []string {
	var lines []string
	for _, f := range flows {
		if f.Publication == nil {
			continue
		}
		public := cmp.Or(f.Dst, "地址待分配") + " " + f.Service
		line := "公网 " + public + " " + publicationAction(f) + "，后端 " + f.Publication.Backend + " " + f.Publication.Service
		if !slices.Contains(lines, line) {
			lines = append(lines, line)
		}
	}
	return lines
}

func publicationAction(f access.Flow) string {
	if f.Publication.PlanStatus == design.NATStatusAdded && f.Status == access.FlowNeedChange {
		return "待新增 NAT 发布"
	}
	return "NAT 发布需确认"
}

// flowSummary counts the flows by answer, for the conclusion line.
func flowSummary(flows []access.Flow) string {
	if len(flows) < 2 {
		return ""
	}
	counts := map[access.FlowStatus]int{}
	for _, f := range flows {
		counts[f.Status]++
	}
	var parts []string
	for _, s := range []access.FlowStatus{access.FlowNeedChange, access.FlowAllowed, access.FlowNoFirewall, access.FlowIndeterminate, access.FlowUnlocated} {
		if counts[s] == 0 {
			continue
		}
		label := map[access.FlowStatus]string{
			access.FlowNeedChange: "需变更", access.FlowAllowed: "已放通", access.FlowNoFirewall: "不经过防火墙",
			access.FlowIndeterminate: "需确认", access.FlowUnlocated: "未定位到防火墙",
		}[s]
		parts = append(parts, itoa(counts[s])+" 条"+label)
	}
	return "（" + itoa(len(flows)) + " 条流：" + strings.Join(parts, "，") + "）"
}

// Display bounds of the default output; -v lifts them, --json holds all.
const (
	maxPremiseApps = 5
	maxPremises    = 10
	maxLineText    = 300 // a free-text line longer than this is cut
)

// cut shortens a line to maxLineText runes, saying how long it was.
func cut(s string, verbose bool) string {
	r := []rune(s)
	if verbose || len(r) <= maxLineText {
		return s
	}
	return string(r[:maxLineText]) + "…（共 " + itoa(len(r)) + " 字，-v 或 --json 查看全部）"
}

// printPremises states what the result assumes (ADR 0017).
func printPremises(p *printer, rep access.Assessment, labels map[string]string, verbose bool) {
	if len(rep.Premises) == 0 {
		return
	}
	p.f("\n前提：\n")
	shown := rep.Premises
	if len(shown) > maxPremises && !verbose {
		shown = shown[:maxPremises]
	}
	for _, pr := range shown {
		p.f("  · %s\n", cut(premiseText(pr, labels, verbose), verbose))
	}
	if rest := len(rep.Premises) - len(shown); rest > 0 {
		p.f("  · 另有 %d 条前提（-vv 或 --format json 查看）\n", rest)
	}
}

// deciderText names the rules that decide a premise's traffic now.
func deciderText(decisions []access.RuleDecision) string {
	parts := make([]string, len(decisions))
	for i, d := range decisions {
		parts[i] = hitLabel(d.RuleID, "")
		if d.RuleID == "" {
			parts[i] = decisionLabel(access.HopDecision{Outcome: d.Outcome})
		}
	}
	return capped(parts, 3, "条策略")
}

func premiseText(pr access.Premise, labels map[string]string, verbose bool) string {
	if len(pr.Kinds) == 1 && pr.Kinds[0] == access.PremiseApplication {
		const how = "（实际应用不同请用 --service app:名称 指定，或加 --strict 保守判定）"
		if len(pr.Applications) == 0 {
			return "应用识别：" + trafficText(pr.Service) + " 不是任何标准应用的端口，按未识别应用处理，按应用匹配的策略都不命中" + how
		}
		limit := maxPremiseApps
		if verbose {
			limit = len(pr.Applications)
		}
		if len(pr.Applications) > limit {
			return "应用识别：按标准端口识别应用（" + capped(pr.Applications, limit, "个应用") + "），应用列表不含它的策略不命中" + how
		}
		return "应用识别：" + trafficText(pr.Service) + " 按标准端口识别为 " + strings.Join(pr.Applications, "、") + "，应用列表不含它的策略不命中" + how
	}
	if len(pr.Kinds) == 1 && pr.Kinds[0] == access.PremiseBridge {
		return cmp.Or(labels[pr.Cluster], pr.Cluster) + " 还有透明（二层）网段，设备清单未绑定其区域网段：按三层路由判定，假设该流量不经过透明网段（如经过，用 firemon zones suggest 生成绑定，或加 --strict）"
	}
	var cond []string
	for _, k := range pr.Kinds {
		switch k {
		case access.PremiseUser:
			cond = append(cond, "按用户匹配，未给出 --user 视为不命中")
		case access.PremiseURLCategory:
			cond = append(cond, "按 URL 分类匹配，未给出 --url-category 视为不命中")
		case access.PremiseSchedule:
			cond = append(cond, "受时间限制，查询时刻不生效")
		case access.PremiseDomain:
			cond = append(cond, "按域名匹配，目的地址视为不属于这些域名的解析结果（如属于，请用 --dst 域名 查询）")
		}
	}
	criteria := ""
	if len(pr.Criteria) > 0 {
		criteria = "（" + strings.Join(pr.Criteria, "、") + "）"
	}
	outcome := "拒绝"
	if pr.Action == firemon.ActionPermit {
		outcome = "放通"
	}
	where := cmp.Or(labels[pr.Cluster], pr.Cluster)
	return where + " " + hitLabel(pr.RuleID, pr.Name) + criteria + strings.Join(cond, "；") +
		"；若命中，" + trafficText(pr.Traffic) + " 将被它" + outcome + "（现由" + deciderText(pr.Decisions) + "决定）"
}

// capped lists the first n items and how many there are in all.
func capped(items []string, n int, unit string) string {
	if len(items) <= n {
		return strings.Join(items, "、")
	}
	return strings.Join(items[:n], "、") + " 等 " + itoa(len(items)) + " " + unit
}

// printFlowTable lists each flow and, firewall by firewall in the order it
// crosses them, the rules deciding it with what they match.
func printFlowTable(p *printer, rep access.Assessment) {
	if len(rep.Flows) == 0 {
		return
	}
	p.f("\n流量明细：\n")
	marks := []string{"①", "②", "③", "④", "⑤", "⑥", "⑦", "⑧", "⑨"}
	for i, f := range rep.Flows {
		apps := ""
		if len(f.Applications) > 0 {
			apps = "（" + strings.Join(f.Applications, "、") + "）"
		}
		p.f("  流 %d  %s → %s  %s%s  %s\n", flowNumber(rep, i), anyAddrText(f.Src), anyAddrText(f.Dst), trafficText(f.Service), apps, currentFlow(f))
		if f.Inside != nil {
			p.f("      两端都在 %s 的 %s 一侧\n", f.Inside.Cluster, f.Inside.Zone)
		}
		if f.Publication != nil && len(f.Publication.BackendHops) > 0 {
			p.f("      后端策略依据：%s %s\n", f.Publication.Backend, f.Publication.Service)
		}
		for j, h := range f.PolicyHops() {
			mark := itoa(j+1) + "."
			if j < len(marks) {
				mark = marks[j]
			}
			printHop(p, rep, mark, h)
		}
	}
}

// printHop writes one firewall on a flow's way: how the flow reaches it,
// and the rules deciding it there with what they match.
func printHop(p *printer, rep access.Assessment, mark string, h access.Hop) {
	p.f("      %s %s", mark, h.EvaluatedMember.Label())
	if pair := zonePair(h.From, h.To); pair != "" {
		p.f("  %s", pair)
	}
	p.f("\n")
	for _, via := range h.Via {
		p.f("         经 %s 的 NAT 转换后到达：%s\n", cmp.Or(deviceLabels(rep)[via.Cluster], via.Cluster), trafficText(via.Translated))
	}
	for _, d := range h.Decisions {
		pair := zonePair(d.From, d.To)
		if pair != "" {
			pair += "  "
		}
		p.f("         %s%s  %s\n", pair, outcomeMark(d.Outcome), decisionLabel(d))
		if pair != "" && d.Traffic != "" {
			p.f("            适用流量：%s\n", trafficText(d.Traffic))
		}
	}

}

// anyAddrText writes the whole address space, as reports print it, as 任意.
func anyAddrText(s string) string {
	switch s {
	case "any", "0.0.0.0/0,::/0", "0.0.0.0/0", "::/0":
		return "任意"
	}
	return s
}

// printZonePairs summarizes a wide request by zone pair on each firewall.
func printZonePairs(p *printer, rep access.Assessment) {
	if !wide(rep) {
		return
	}
	p.f("\n区域对汇总：\n")
	for _, f := range rep.Firewalls {
		p.f("  %s\n", firewallLabel(f))
		for _, zp := range f.ZonePairs {
			parts := []string{}
			if zp.Permits > 0 {
				parts = append(parts, "放通 "+itoa(zp.Permits)+" 条策略")
			}
			if zp.Denies > 0 {
				parts = append(parts, "拒绝 "+itoa(zp.Denies)+" 条策略")
			}
			if zp.Default {
				parts = append(parts, "其余默认拒绝")
			}
			if zp.Unknown > 0 {
				parts = append(parts, "需确认 "+itoa(zp.Unknown)+" 处")
			}
			p.f("    %s → %s：%s（策略 %s）\n", orDash(zp.From), orDash(zp.To), strings.Join(parts, "，"), cmp.Or(strings.Join(zp.Rules, "、"), "无"))
		}
	}
}

// wide reports a request decided by many rules: its zone-pair summary
// comes before the flows.
func wide(rep access.Assessment) bool {
	n := 0
	for _, f := range rep.Firewalls {
		for _, zp := range f.ZonePairs {
			n += zp.Permits + zp.Denies
		}
	}
	return n > 6
}

func flowNumber(rep access.Assessment, index int) int {
	if m := rep.FlowMatrix; m != nil && m.First > 0 {
		return m.First + index
	}
	return index + 1
}

// flowTable reports whether the report lists its flows: several flows, or
// one through several firewalls or zone pairs on the same firewall.
func flowTable(rep access.Assessment) bool {
	if rep.SameEndpoint() {
		return true
	}
	if m := rep.FlowMatrix; m != nil && m.Page > 0 {
		return true // an empty selected page still suppresses unpaged device rows
	}
	if len(rep.Flows) != 1 {
		return len(rep.Flows) > 1
	}
	hops := rep.Flows[0].PolicyHops()
	return len(hops) > 1 || len(hops) == 1 && len(hopZoneRows(hops[0])) > 1
}

func outcomeMark(o query.Outcome) string {
	switch o {
	case query.OutcomePermit:
		return "✓ 放通"
	case query.OutcomeDeny:
		return "✗ 拒绝"
	case query.OutcomeDefault:
		return "✗ 默认拒绝"
	case query.OutcomeUnknown, query.OutcomeUnset:
		return "? 需确认"
	default:
		return "?"
	}
}

func decisionLabel(d access.HopDecision) string {
	if d.RuleID == "" {
		switch d.Outcome {
		case query.OutcomePermit:
			return "默认动作放通"
		case query.OutcomeDeny, query.OutcomeDefault:
			return "默认拒绝"
		case query.OutcomeUnknown, query.OutcomeUnset:
			return "匹配条件需确认"
		}
	}

	return hitLabel(d.RuleID, d.Name) + "（第 " + itoa(d.RuleNumber) + " 条）"
}

// deviceLabels names each cluster by its evaluated member.
func deviceLabels(rep access.Assessment) map[string]string {
	out := map[string]string{}
	for _, f := range rep.Firewalls {
		out[f.Cluster] = firewallLabel(f)
	}
	return out
}

// firewallLabel is the evaluated member as "NAME(IP)".
func firewallLabel(f access.Firewall) string {
	return access.Device(f).Label()
}

func configurationEvidence(e inventory.Evidence) string {
	if e.Fingerprint == "" {
		return ""
	}
	source := map[string]string{"snapshot": "快照", "file": "配置文件", "device": "在线设备", "archive": "环境缓存", "model": "配置模型", "planned": "叠加前序计划"}[e.Source]
	parts := []string{strings.TrimSpace(source + " " + cmp.Or(e.SnapshotID, e.Snapshot, e.File))}
	if !e.CollectedAt.IsZero() {
		parts = append(parts, "采集于 "+e.CollectedAt.Format(time.RFC3339))
	} else if !e.ImportedAt.IsZero() {
		parts = append(parts, "导入于 "+e.ImportedAt.Format(time.RFC3339))
	}
	parts = append(parts, "指纹 "+e.Fingerprint[:min(16, len(e.Fingerprint))])
	if note := runningSaveWarning(e); note != "" {
		parts = append(parts, note)
	}
	if len(parts) == 3 {
		return parts[0] + "\n    " + strings.Join(parts[1:], "，")
	}
	return strings.Join(parts, "，")
}

func runningSaveWarning(e inventory.Evidence) string {
	switch e.Persistence {
	case "", "confirmed":
		return ""
	case "failed":
		return "运行配置已经验证，设备保存失败"
	default:
		return "运行配置已经验证，设备保存或提交未确认"
	}
}

// haLine lists the peers registered with the member identified in the device heading.
func haLine(f access.Firewall) string {
	if len(f.Devices) < 2 {
		return ""
	}
	others := make([]string, 0, len(f.Devices)-1)
	for _, d := range f.Devices[1:] {
		others = append(others, d.Label())
	}
	line := "HA 集群 " + f.Cluster + "，其他登记成员 " + strings.Join(others, "、")
	if d := f.Devices[0]; d.Evidence.HA.Valid() {
		line += fmt.Sprintf("，评估成员声明 %s，观测 %s（%s）",
			cmp.Or(string(d.DeclaredRole), "未声明"), d.Evidence.HA.Role, d.Evidence.HA.ObservedAt.Format(time.RFC3339))
	}
	return line
}

// printPlannedRule puts new objects before their first use, then shows the change.
func (v reportView) printPlannedRule(p *printer, n int, pr access.PlannedRule) {
	r := pr.Rule
	if v.detail {
		v.objects.printBefore(p, "    ", r, true)
	}
	indent := "      "
	if pr.Kind == "add" {
		anchor := "置于策略末尾"
		if pr.Before != "" {
			anchor = "置于策略 " + pr.Before + " 之前"
		}
		p.f("\n    %d. 新增策略 %s（%s）", n, cmp.Or(r.Name, r.RuleID), anchor)
		if !v.detail {
			if r.RuleID != "" && r.Name != "" && r.RuleID != r.Name {
				p.f("  ID %s", r.RuleID)
			}
			p.f("  %s\n", actionName(r.Action))
			if r.Description != "" {
				p.f("      描述：%s\n", r.Description)
			}
			return
		}
		p.f("\n")
	} else {
		p.f("\n    %d. 修改%s\n", n, hitLabel(r.RuleID, r.Name))
		if before := pr.Original; before != nil {
			for _, field := range pr.Fields {
				label := map[string]string{"source": "源地址", "destination": "目的地址", "service": "服务"}[field]
				if v.detail {
					p.f("      修改前%s：%s\n", label, ruleReferences(before.Members(field), false))
				}
				if added := pr.AddedMembers[field]; len(added) > 0 {
					p.f("      新增%s成员：%s\n", label, ruleReferences(added, false))
				}
			}
		}
		if !v.detail {
			return
		}
		p.f("\n      修改后策略定义\n")
		indent += "  "
	}
	p.f("%sID：%s  顺序：第 %d 条\n", indent, r.RuleID, r.RuleNumber)
	printRuleFields(p, indent, r)
}

// warningNotes are the input notes shown without -v: readings that may
// not be what the operator meant.
func warningNotes(notes []intake.Note) []intake.Note {
	var out []intake.Note
	for _, n := range notes {
		if n.Code == intake.CodeNetworkHost {
			out = append(out, n)
		}
	}
	return out
}

// anyTraffic writes "any" in "src -> dst service" as 任意.
func anyTraffic(part string) string {
	src, rest, ok := strings.Cut(part, " -> ")
	if !ok {
		return part
	}
	dst, svc, _ := strings.Cut(rest, " ")
	if svc == "any" {
		svc = "任意服务"
	}
	return strings.TrimSpace(anyAddrText(src) + " -> " + anyAddrText(dst) + " " + svc)
}

// flowVerdict is a firewall's verdict in flows, matching the flow table.
func flowVerdict(f access.Firewall) string {
	c := f.FlowCounts
	unit := " 条流"
	if c.Aggregated {
		unit = " 组汇总流量"
	}
	var parts []string
	if c.Allowed > 0 {
		parts = append(parts, "放通 "+itoa(c.Allowed)+unit)
	}
	if c.NeedChange > 0 {
		parts = append(parts, "需变更 "+itoa(c.NeedChange)+unit)
	}
	if c.Unknown > 0 {
		parts = append(parts, "需确认 "+itoa(c.Unknown)+unit)
	}
	if len(parts) == 0 {
		return firewallVerdict(f)
	}
	return strings.Join(parts, "，")
}

// maxRejected bounds the candidates a plan says it did not modify.
const maxRejected = 2

// printRejected says, when a plan adds rules and modifies none, which
// existing rules came closest and why they were not modified: the
// operator asked for the best rule to be modified when one partly fits.
func printRejected(p *printer, f access.Firewall, planned []access.PlannedRule) {
	if slices.ContainsFunc(planned, func(pr access.PlannedRule) bool { return pr.Kind != "add" }) || len(planned) == 0 {
		return
	}
	n := 0
	for _, c := range f.Candidates {
		if c.Recommended || len(c.Reasons) == 0 {
			continue
		}
		if n == maxRejected {
			break
		}
		n++
		reasons := make([]string, len(c.Reasons))
		for i, r := range c.Reasons {
			reasons[i] = text(reasonText, r, string(r))
		}
		p.f("    未选择修改%s：源%s，目的%s，服务%s；%s\n", hitLabel(c.RuleID, c.Name), text(relationText, c.Src, c.Src.String()),
			text(relationText, c.Dst, c.Dst.String()), text(relationText, c.Service, c.Service.String()), strings.Join(reasons, "；"))
	}
	if n == 0 {
		p.f("    未选择修改已有策略：没有只差一个维度、且扩展后不放通需求外流量的策略\n")
	}
}

var riskLevelText = map[design.RiskLevel]string{design.RiskLow: "低", design.RiskMedium: "中", design.RiskHigh: "高"}

// printRisks grades what the plan opens, most severe first.
func printRisks(p *printer, risks []design.Risk) {
	for _, r := range risks {
		p.f("    风险：%s｜%s\n", text(riskLevelText, r.Level, r.Level.String()), cut(riskText(r), false))
	}
}

// riskText says what a risk is about.
func riskText(r design.Risk) string {
	switch r.Code {
	case design.RiskAnyAddress:
		return "策略 " + r.Rule + " 的源或目的为任意"
	case design.RiskWideNetwork:
		return "策略 " + r.Rule + " 放通的网段宽于 /16：" + r.Detail
	case design.RiskAnyService:
		return "策略 " + r.Rule + " 放通全部服务"
	case design.RiskManyPorts:
		return "策略 " + r.Rule + " 放通的端口超过 100 个：" + r.Detail
	case design.RiskSensitiveService:
		return "策略 " + r.Rule + " 跨区放通高危服务 " + r.Detail
	case design.RiskBypassIsolation:
		return "新策略排在拒绝策略 " + r.Rule + " 之前，将对网段隔离范围内的本次流量优先放通（" + trafficText(r.Detail) + "）"
	case design.RiskBypassDeny:
		return "新策略排在拒绝策略 " + r.Rule + " 之前，将对本次流量优先放通（" + trafficText(r.Detail) + "）"
	default:
		return string(r.Code) + " " + r.Rule
	}
}
