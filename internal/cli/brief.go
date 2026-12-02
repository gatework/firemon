package cli

import (
	"io"
	"strings"

	"github.com/gatework/netops/term"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/report"
)

// printBrief shows the current path decisions before any proposed change.
func printBrief(w io.Writer, result searchReport, v reportView) error {
	rep := result.displayedReport()
	p := &printer{w: w}
	p.f("结论：%s%s\n", result.conclusion(v.dependsOn...), result.flowSummary())
	for _, line := range publicationLines(rep.Flows) {
		p.f("%s\n", line)
	}
	if len(rep.Premises) > 0 {
		p.f("前提：%s（-v 查看说明）\n", premisesShort(rep.Premises))
	}
	briefWarnings(p, rep, v)
	if len(rep.Flows) > 0 {
		p.f("\n访问判定\n")
	}
	for i, f := range rep.Flows {
		if i > 0 {
			p.f("\n")
		}
		p.f("  %s → %s %s  %s\n", anyAddrText(f.Src), anyAddrText(f.Dst), flowServiceText(f), currentFlow(f))
		if f.Inside != nil {
			p.f("  %s，区域 %s 同侧\n", f.Inside.Cluster, f.Inside.Zone)
		}
		for _, h := range f.PolicyHops() {
			path := strings.TrimSpace(h.Device.Label() + "  " + zonePair(h.From, h.To))
			decision := hopDecisions(h)
			if term.Width(path)+term.Width(decision)+6 > 72 {
				p.f("    %s\n      %s\n", path, decision)
			} else {
				p.f("    %s  %s\n", path, decision)
			}
		}
	}
	for _, f := range rep.Firewalls {
		p.f("\n■ %s：%s\n", firewallLabel(f), firewallVerdict(f))
		printDeviceWorkflow(p, f, v)
	}
	return p.err
}

// briefWarnings are the lines that change how the answer reads.
func briefWarnings(p *printer, rep report.Report, v reportView) {
	if warn := warningNotes(rep.Notes); len(warn) > 0 {
		printNotes(p, warn)
	}
	for _, name := range rep.ZonesNeeded {
		p.f("提示：%s\n", zonesHint(name, rep, v.single))
	}
	for _, gap := range rep.UnlocatedDomains {
		p.f("%s\n", domainGapText(gap))
	}
	if msg := excludedText(rep.Excluded); msg != "" {
		p.f("%s\n", cut(msg, false))
	}
}

func briefChange(p *printer, f report.Firewall) {
	if f.Plan == nil {
		if f.Status == report.StatusFullMatch {
			p.f("  处置：该设备已放通，无需变更或回退。\n")
		} else {
			p.f("  处置：仅核查现状；需要方案时去掉 --no-design。\n")
		}
		return
	}
	if f.Plan.NAT != nil {
		p.f("  NAT 设计：%s\n", natOutcomeText(f.Plan.NAT))
	}
	if !f.Plan.Ready() {
		if f.Status == report.StatusFullMatch && firewallReview(f, true) == "" {
			p.f("  处置：该设备已放通，无需变更或回退。\n")
		} else if why := firewallReview(f, true); why != "" {
			p.f("  处置：需确认。%s\n", why)
		}
		return
	}
	p.f("  拟议变更：%s\n", actionSummary(f.Plan))
	for i, pr := range f.Planned {
		writePlannedRule(p, i+1, pr, true)
	}
	for _, r := range f.Risks {
		if r.Level >= design.RiskHigh || r.Code == design.RiskBypassDeny {
			p.f("\n  风险：%s\n", cut(riskText(r), false))
		}
	}
	if f.Artifact != "" {
		p.f("  方案文件 %s\n", f.Artifact)
	}
}

// premisesShort names each distinct assumption once, in report order.
func premisesShort(premises []report.Premise) string {
	var parts []string
	seen := map[string]bool{}
	for _, pr := range premises {
		for _, kind := range pr.Kinds {
			if seen[kind] {
				continue
			}
			seen[kind] = true
			part := kind
			switch kind {
			case report.PremiseApplication:
				part = "应用识别：" + trafficText(pr.Service) + " 按未识别应用判定"
				if len(pr.Applications) > 0 {
					part = "应用识别：" + trafficText(pr.Service) + " 按标准端口识别为 " + capped(pr.Applications, 3, "个应用")
				}
			case report.PremiseBridge:
				part = "按三层路由判定，假设不经过透明网段"
			case report.PremiseUser:
				part = "未指定用户，按用户条件不命中"
			case report.PremiseURLCategory:
				part = "未指定 URL 分类，按分类条件不命中"
			case report.PremiseDomain:
				part = "按目的地址不属于规则域名的解析结果判定"
			case report.PremiseSchedule:
				part = "按时间计划在查询时刻不生效判定"
			}
			parts = append(parts, part)
		}
	}
	return strings.Join(parts, "；")
}

// flowServiceText writes a service, protocol numbers as ip/N.
func flowServiceText(f report.Flow) string {
	service := strings.TrimPrefix(protocolNumbers("x -> x "+f.Service), "x -> x ")
	if f.ExplicitApplications {
		apps := "应用 " + strings.Join(f.Applications, "、")
		if f.Service == "any" {
			return apps
		}
		return service + "（" + apps + "）"
	}
	if f.Service == "any" {
		return "任意服务"
	}
	return service
}

func zonePair(from, to string) string {
	if from == "" && to == "" {
		return ""
	}
	return orDash(from) + " → " + orDash(to)
}

// hopDecisions keeps each deciding rule next to its own outcome.
func hopDecisions(h report.Hop) string {
	if len(h.Decisions) == 0 {
		return "缺少策略命中依据"
	}
	parts := make([]string, len(h.Decisions))
	for i, d := range h.Decisions {
		parts[i] = decisionLabel(d)
		if d.Rule != "" && d.Rule != "(default)" {
			parts[i] = outcomeMark(d.Outcome) + " " + parts[i]
		}
	}
	return strings.Join(parts, "、")
}

func currentFlow(f report.Flow) string {
	if f.Publication != nil {
		return publicationAction(f)
	}
	if f.Status != report.FlowNeedChange {
		return text(flowStatusText, f.Status, f.Status.String())
	}
	var permit, deny, fallback bool
	hops := f.PolicyHops()
	for _, h := range hops {
		for _, d := range h.Decisions {
			switch d.Outcome {
			case query.OutcomePermit:
				permit = true
			case query.OutcomeDeny:
				deny = true
			case query.OutcomeDefault:
				fallback = true
			case query.OutcomeUnknown, query.OutcomeUnset:
				return "需确认"
			}
		}
	}
	switch {
	case permit && (deny || fallback):
		if len(hops) == 1 {
			return "部分放通、部分拒绝"
		}
		return "沿途有设备拒绝"
	case deny:
		return "已拒绝"
	case fallback:
		return "默认拒绝"
	default:
		return "需核实拒绝依据"
	}
}
