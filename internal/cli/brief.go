package cli

import (
	"io"
	"strings"

	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/report"
)

// printBrief renders the operator's change ticket or the business access check.
func printBrief(w io.Writer, result searchReport, v reportView) error {
	rep := result.displayedReport()
	p := &printer{w: w}
	if v.markdown {
		p.f("**结论**：%s\n\n", mdText(v.summary(result)))
	} else {
		p.f("结论：%s\n", v.summary(result))
	}
	deviceProse(p, v.markdown, func(out *printer) {
		if len(rep.Premises) > 0 {
			out.f("前提：%s（-v 查看说明）\n", premisesShort(rep.Premises))
		}
		if notes := warningNotes(rep.Notes); len(notes) > 0 {
			printNotes(out, notes)
		}
		if !v.access {
			for _, line := range publicationLines(result.Flows) {
				out.f("%s\n", line)
			}
			printPendingScopes(out, rep)
		}
	})
	if v.access || rep.SameEndpoint() || rep.FlowMatrix != nil && rep.FlowMatrix.Page > 0 {
		printAccessRows(p, rep, v.markdown)
	}
	if v.access {
		return p.err
	}
	v.partial = result.NeedsReview
	for _, f := range rep.Firewalls {
		label := firewallLabel(f) + "：" + firewallVerdict(f)
		if v.markdown {
			p.f("\n### %s\n\n", mdText(label))
		} else {
			p.f("\n■ %s\n", label)
		}
		printDeviceWorkflow(p, f, v)
	}
	return p.err
}

func printPendingScopes(p *printer, rep report.Report) {
	if len(rep.PendingScopes) == 0 {
		return
	}
	p.f("\n待确认范围\n")
	for _, scope := range rep.PendingScopes {
		p.f("  %s  %s\n", accessScopeText(scope), scope.Reason)
	}
}

func accessScopeText(s report.AccessScope) string {
	f := report.Flow{Service: s.Service, Applications: s.Applications, ExplicitApplications: len(s.Applications) > 0}
	dst := anyAddrText(s.Dst)
	if s.Domain != "" && s.Domain != s.Dst {
		dst = s.Domain + "（" + dst + "）"
	}
	parts := []string{anyAddrText(s.Src) + " → " + dst + " " + flowServiceText(f)}
	if s.ExcludeSameEndpoint {
		parts = append(parts, "不含源和目的为同一主机的组合")
	}
	for _, field := range []struct{ label, value string }{
		{"区域", zonePair(s.FromZone, s.ToZone)}, {"虚拟路由", s.VirtualRouter},
		{"入接口", s.IngressInterface}, {"用户", strings.Join(s.Users, "、")},
		{"URL 分类", strings.Join(s.URLCategories, "、")},
	} {
		if field.value != "" {
			parts = append(parts, field.label+" "+field.value)
		}
	}
	return strings.Join(parts, "  ")
}

// printAccessRows keeps the original endpoint items together, one decision per row.
func printAccessRows(p *printer, rep report.Report, markdown bool) {
	if len(rep.Flows) == 0 {
		return
	}
	if markdown {
		p.f("\n**访问判定**\n\n| # | 源 | 目的 | 服务 | 当前策略判定 |\n|---|---|---|---|---|\n")
	} else {
		p.f("\n访问判定\n")
	}
	for i, f := range rep.Flows {
		src, dst, service := anyAddrText(f.Src), anyAddrText(f.Dst), flowServiceText(f)
		if markdown {
			mdRow(p, []string{itoa(flowNumber(rep, i)), src, dst, service, currentFlow(f)})
		} else {
			p.f("  %d. %s → %s %s  %s\n", flowNumber(rep, i), src, dst, service, currentFlow(f))
		}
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

func briefChange(p *printer, f report.Firewall, v reportView) {
	if f.Plan != nil && f.Plan.NAT != nil {
		p.f("  NAT 设计：%s\n", natOutcomeText(f.Plan.NAT))
	}
	p.f("  拟议变更：%s\n", actionSummary(f.Plan))
	for i, pr := range f.Planned {
		v.printPlannedRule(p, i+1, pr)
	}
	printRisks(p, f.Risks)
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
			if !seen[part] {
				seen[part] = true
				parts = append(parts, part)
			}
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
		if len(hops) == 1 || f.PartiallyAllowed() {
			return "部分放通、部分拒绝"
		}
		if deny {
			return "沿途有明确拒绝"
		}
		return "沿途有默认拒绝"
	case deny:
		return "明确拒绝"
	case fallback:
		return "默认拒绝"
	default:
		return "需核实拒绝依据"
	}
}
