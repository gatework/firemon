package cli

import (
	"cmp"
	"slices"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/design"
)

// printAction says what to do on the firewall: nothing, the verified
// commands, or what to confirm first.
func printAction(p *printer, f access.ClusterAssessment, v reportView) {
	plan := f.Plan
	if f.Status == access.StatusFullMatch && !plan.Ready() {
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
		} else if f.Status == access.StatusIndeterminate {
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
	p.f("  处置：%s，目标设备 %s%s（已验证只放通本次请求）\n", actionSummary(plan), firewallLabel(f), haNote(f.Devices, f.EvaluatedMember.Name))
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
func (v reportView) printChanges(p *printer, planned []access.PlannedRule, changes []design.Change) {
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
