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
		hops := f.PolicyHops()
		for _, h := range hops {
			for _, row := range hopZoneRows(h) {
				printBriefHop(p, f, row, len(hops) == 1)
			}
		}
	}
	for _, f := range rep.Firewalls {
		p.f("\n■ %s", firewallLabel(f))
		if verdict := briefFirewallVerdict(f); verdict != "" {
			p.f("：%s", verdict)
		}
		p.f("\n")
		printDeviceWorkflow(p, f, v)
	}
	return p.err
}

func printBriefHop(p *printer, f report.Flow, h report.Hop, single bool) {
	path := strings.TrimSpace(h.Device.Label() + "  " + zonePair(h.From, h.To))
	decision := briefHopDecision(f, h, single)
	if term.Width(path)+term.Width(decision)+6 > 72 {
		p.f("    %s\n      %s\n", path, decision)
	} else {
		p.f("    %s  %s\n", path, decision)
	}
}

// hopZoneRows presents alternative paths on the same physical device.
func hopZoneRows(h report.Hop) []report.Hop {
	if len(h.Decisions) < 2 || h.From != "" || h.To != "" {
		return []report.Hop{h}
	}
	var rows []report.Hop
	index := make(map[[2]string]int)
	for _, d := range h.Decisions {
		pair := [2]string{d.From, d.To}
		i, ok := index[pair]
		if !ok {
			i = len(rows)
			index[pair] = i
			row := h
			row.From, row.To, row.Decisions = d.From, d.To, nil
			rows = append(rows, row)
		}
		rows[i].Decisions = append(rows[i].Decisions, d)
	}
	return rows
}

// Explicit permit and deny rules carry their own verdict beside the scope.
func briefFirewallVerdict(f report.Firewall) string {
	explicit := len(f.Rules) > 0 && (f.Status == report.StatusFullMatch || f.Status == report.StatusBlocked)
	if explicit && !undecided(f) && (f.Plan == nil || f.Plan.NAT == nil) {
		return ""
	}
	return firewallVerdict(f)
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

func briefChange(p *printer, f report.Firewall, v reportView) {
	if f.Plan != nil && f.Plan.NAT != nil {
		p.f("  NAT 设计：%s\n", natOutcomeText(f.Plan.NAT))
	}
	if !f.Plan.Ready() {
		if why := firewallReview(f, f.Plan != nil); why != "" {
			p.f("  处置：需确认。%s\n", why)
		} else if f.Status == report.StatusFullMatch {
			p.f("  处置：无需变更\n")
		} else if f.Plan == nil {
			p.f("  处置：仅核查现状；需要方案时去掉 --no-design。\n")
		}
		return
	}
	p.f("  拟议变更：%s\n", actionSummary(f.Plan))
	for i, pr := range f.Planned {
		v.printPlannedRule(p, i+1, pr)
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

// The flow already states the outcome when a single rule settles the whole path.
func briefHopDecision(f report.Flow, h report.Hop, single bool) string {
	if single && f.Publication == nil && len(h.Decisions) == 1 {
		d := h.Decisions[0]
		allowed := d.Outcome == query.OutcomePermit && f.Status == report.FlowAllowed
		denied := d.Outcome == query.OutcomeDeny && f.Status == report.FlowNeedChange
		if (allowed || denied) && d.Rule != "" && d.Rule != "(default)" {
			return "策略 " + d.Rule
		}
	}
	return hopDecisions(h)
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
	switch f.InputIssue {
	case "same_endpoint":
		return "源和目的为同一主机"
	case "address_family_mismatch":
		return "地址族不同，无法构成报文"
	}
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
