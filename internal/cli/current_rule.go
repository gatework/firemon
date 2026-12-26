package cli

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
)

// printExistingRules shows each configured rule once per device, even when
// several flows match. A possible or fallback match is labelled as such.
func printExistingRules(p *printer, f access.ClusterAssessment, v reportView) {
	if v.objects == nil {
		v.objects = newRuleObjectSet(f.Plan)
	}
	conditional := make(map[string]bool)
	printed := make(map[string]bool)
	domainRules := make(map[string]bool)
	printDomainMatches(p, f, v, printed, domainRules)
	focusDomain := !v.detail && v.domain != "" && len(domainRules) > 0 && f.Status == access.StatusFullMatch && len(f.Undecided)+len(f.Blocked) == 0
	for _, path := range f.Paths {
		for _, hit := range path.ConditionalHits {
			conditional[hit.RuleID] = true
			lines := conditionalHitLines(path, hit, v.detail, focusDomain, domainRules[hit.RuleID])
			deviceProse(p, v.markdown, func(out *printer) {
				for _, line := range lines {
					if !printed[line] {
						out.f("%s\n", line)
						printed[line] = true
					}
				}
			})
		}
	}
	seen := make(map[string]bool)
	show := func(role string, r *access.RuleDetail) {
		if r == nil || seen[r.RuleID] {
			return
		}
		seen[r.RuleID] = true
		printCurrentRule(p, role, *r, v)
	}
	for _, r := range f.Rules {
		permit, deny := "命中放通策略", "命中拒绝策略"
		if conditional[r.RuleID] {
			permit, deny = "条件放通策略", "条件拒绝策略"
		}
		var roles []string
		for _, set := range []struct {
			label string
			hits  []access.Hit
		}{
			{permit, f.Permitted}, {deny, f.Blocked},
			{"可能命中，需确认", f.Undecided}, {"未决条件不匹配时的后续策略", f.Otherwise},
		} {
			if slices.ContainsFunc(set.hits, func(h access.Hit) bool { return h.HasRule() && h.RuleID == r.RuleID }) {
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

func printDomainMatches(p *printer, f access.ClusterAssessment, v reportView, printed, domainRules map[string]bool) {
	for _, path := range f.Paths {
		for _, match := range path.DomainMatches {
			domainRules[match.RuleID] = true
			line := fmt.Sprintf("  域名条件：%s 匹配 %s（策略 %s，%s → %s）", path.Domain, strings.Join(match.Patterns, "、"), match.RuleID, path.From, path.To)
			if !v.detail && f.Status == access.StatusFullMatch && !slices.ContainsFunc(path.ConditionalHits, func(h access.PathHit) bool { return h.RuleID == match.RuleID }) {
				line += "。按策略顺序检查，该路径上没有前序拒绝策略拦截匹配流量。"
			}
			if !printed[line] {
				deviceProse(p, v.markdown, func(out *printer) { out.f("%s\n", line) })
				printed[line] = true
			}
		}
	}
}

func conditionalHitLines(path access.Path, hit access.PathHit, detail, focusDomain, domainMatch bool) []string {
	inferred := path.AppInferred && path.AppDecisive
	if focusDomain && !inferred {
		if !domainMatch {
			return nil
		}
		if len(hit.EarlierDenies) > 0 {
			return []string{"  放行取决于前序拒绝策略 " + strings.Join(hit.EarlierDenies, "、") + " 的生效条件。"}
		}
		line := fmt.Sprintf("  %s → %s：在本次评估条件下，策略 %s 前没有会拦截该流量的拒绝策略。", path.From, path.To, hit.RuleID)
		if len(hit.Earlier) > 0 {
			line += "前面的策略 " + strings.Join(hit.Earlier, "、") + " 若先匹配，也会放行。"
		}
		return []string{line}
	}
	var terms []string
	if inferred {
		terms = append(terms, "按端口推断应用为"+cmp.Or(strings.Join(path.Applications, "、"), "未识别应用"))
	}
	if !detail {
		ordered := append(slices.Clone(hit.Earlier), hit.RuleID)
		lines := []string{fmt.Sprintf("  候选路径 %s → %s，匹配顺序：%s（%s）", path.From, path.To, strings.Join(ordered, " → "), hit.Traffic)}
		if inferred {
			lines = append(lines, "    前提："+terms[0])
		}
		for _, id := range hit.Earlier {
			if criteria := hit.EarlierCriteria[id]; len(criteria) > 0 {
				lines = append(lines, "    前序策略 "+id+" 的配置条件："+strings.Join(criteria, "，"))
			}
		}
		return lines
	}
	for _, c := range path.Conditions {
		match := " 不命中"
		if c.Matches {
			match = " 命中"
		}
		terms = append(terms, c.PolicyRoute+match)
	}
	if len(hit.Earlier) > 0 {
		terms = append(terms, "前序策略 "+strings.Join(hit.Earlier, "、")+" 均不匹配")
	}
	return []string{fmt.Sprintf("  若 %s，%s → %s，首条匹配策略 %s（%s）", strings.Join(terms, " 且 "), path.From, path.To, hit.RuleID, hit.Traffic)}
}

func printCurrentRule(p *printer, role string, r access.RuleDetail, v reportView) {
	title, indent := currentRuleTitle(role, r), "  "
	if v.detail {
		deviceProse(p, v.markdown, func(out *printer) {
			v.objects.printBefore(out, "  ", r, false)
			out.f("\n  %s\n", role)
			printRuleDetail(out, r)
		})
		title, indent = "配置原文 · "+hitLabel(r.RuleID, r.Name), "    "
	}
	v.nativeHeading(p, indent, title)
	deviceProse(p, v.markdown, func(out *printer) {
		if !v.detail {
			out.f("%s  动作：%s  区域：%s  时间：%s\n", indent, actionName(r.Action), ruleZones(r), cmp.Or(timeBound(r), "永久"))
		}
		printMatchedObjects(out, indent+"  ", r)
	})
	v.matchedRequests(p, indent, r.MatchedRequests)
	if lines := slices.Concat(v.objects.nativeLines(r), r.ConfigLines); len(lines) > 0 {
		v.nativeLines(p, indent, lines)
	}
	if len(r.ConfigLines) > 0 {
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

func currentRuleTitle(role string, r access.RuleDetail) string {
	position := "第 " + itoa(r.RuleNumber) + " 条"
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
	return role + " · " + strings.TrimPrefix(hitLabel(r.RuleID, r.Name), "策略 ") + "（" + position + "）"
}

func printRuleDetail(p *printer, r access.RuleDetail) {
	p.f("    ID：%s  名称：%s  顺序：第 %d 条\n", r.RuleID, cmp.Or(r.Name, "未命名"), r.RuleNumber)
	printRuleFields(p, "      ", r)
}

func ruleZones(r access.RuleDetail) string {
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
func printRuleFields(p *printer, indent string, r access.RuleDetail) {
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

func printRuleConditions(p *printer, indent string, r access.RuleDetail) {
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
