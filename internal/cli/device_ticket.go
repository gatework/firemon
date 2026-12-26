package cli

import (
	"slices"
	"strings"

	"github.com/gatework/firemon/access"
)

// printDeviceWorkflow keeps the decision, native snapshot and executable change
// together, with the same ordering in terminal output and Markdown tickets.
func printDeviceWorkflow(p *printer, f access.ClusterAssessment, v reportView) {
	v.objects = newRuleObjectSet(f.Plan)
	deviceProse(p, v.markdown, func(out *printer) {
		printDiscarded(out, f)
		if v.detail {
			printFirewallDetails(out, f, v)
			return
		}
		if note := runningSaveWarning(access.Device(f).Evidence); note != "" {
			out.f("  配置依据：%s\n", note)
		}
		for _, conflict := range f.ZoneConflicts {
			out.f("  %s\n", zoneConflictText(conflict))
		}
	})
	printExistingRules(p, f, v)
	if f.Candidate != nil && !v.access {
		v.nativeBlock(p, "  ", "候选放通配置（已在本设备配置上验证，实际路径待确认）", f.Candidate.Commands)
		v.nativeBlock(p, "  ", "候选配置的回退命令", f.Candidate.Rollback)
	}
	if v.access {
		return
	}
	if v.detail || f.Plan.Ready() {
		p.f("\n")
	}
	deviceProse(p, v.markdown, func(out *printer) {
		if len(f.Planned) > 0 && slices.ContainsFunc(f.Paths, func(path access.Path) bool {
			return path.AppInferred && path.AppDecisive
		}) {
			out.f("  应用范围提醒：端口推断只用于核查现状。方案按完整申请验证，未指定应用的端口覆盖任意应用。若只需一种应用，请单独指定端口和 --application。\n")
		}
		if v.partial {
			for _, scope := range f.ChangeScopes {
				out.f("  已验证范围：%s\n", accessScopeText(scope))
			}
			if len(f.ChangeScopes) == 0 && f.Plan.Ready() {
				out.f("  此设备的方案尚未取得完整路径依据。\n")
				return
			}
		}
		if v.detail {
			printAction(out, f, v)
		} else if f.Plan.Ready() {
			briefChange(out, f, v)
		}
	})
	if !v.suppressScripts {
		printDeviceScripts(p, f, v)
	}
}

func printDiscarded(out *printer, f access.ClusterAssessment) {
	for _, d := range f.Discarded {
		action := "丢弃"
		if len(d.Conditions) > 0 {
			action = "可能丢弃"
		}
		scope := access.Scope{Src: d.Original.Src.String(), Dst: d.Original.Dst.String(), Service: d.Original.Service.String(), Domain: d.Domain, VirtualRouter: d.VirtualRouter, IngressInterface: d.Ingress}
		if d.Domain != "" && !d.DomainResolved {
			scope.Dst = d.Domain
		}
		if d.Application != "" {
			scope.Applications = []string{d.Application}
		}
		out.f("  策略路由 %s %s  %s\n", d.PolicyRoute, action, accessScopeText(scope))
		if d.ApplicationMember != "" && d.ApplicationMember != d.Application {
			out.f("    应用成员 %s\n", d.ApplicationMember)
		}
		for _, condition := range d.Conditions {
			out.f("    前提：%s\n", conditionText(condition))
		}
	}
}

// printDeviceScripts nests each vendor script under its device and direction.
func printDeviceScripts(p *printer, f access.ClusterAssessment, v reportView) {
	label := firewallLabel(f)
	if len(f.Scripts) > 0 && len(f.ScriptTicketLines) > 0 {
		rows := make([]string, len(f.ScriptTicketLines))
		for i, line := range f.ScriptTicketLines {
			rows[i] = itoa(line)
		}
		title := label + "（CSV 第 " + strings.Join(rows, "、") + " 行）"
		if v.markdown {
			p.f("\n### %s\n", mdText(title))
		} else {
			p.f("\n■ %s\n", title)
		}
	}
	for _, script := range f.Scripts {
		for _, block := range []struct {
			title string
			lines []string
		}{
			{"变更命令：" + label + "（配置模式，按序执行）", script.Commands},
			{"回退命令：" + label + "（变更已完整执行后，按序执行）", script.Rollback},
		} {
			v.nativeBlock(p, "  ", block.title, block.lines)
		}
	}
	if len(f.Scripts) > 0 {
		deviceProse(p, v.markdown, func(out *printer) {
			out.f("\n  人工执行时，先核对变更或回退结果，再按设备流程提交或保存配置。\n")
		})
	}
}

// deviceProse escapes operator-readable lines while native configuration stays literal.
func deviceProse(p *printer, markdown bool, write func(*printer)) {
	if !markdown {
		write(p)
		return
	}
	var buffer strings.Builder
	write(&printer{w: &buffer})
	for line := range strings.Lines(buffer.String()) {
		if line = strings.TrimSpace(line); line == "" {
			p.f("\n")
		} else {
			p.f("%s  \n", mdText(line))
		}
	}
}

func (v reportView) nativeBlock(p *printer, indent, title string, lines []string) {
	if len(lines) != 0 {
		v.nativeHeading(p, indent, title)
		v.nativeLines(p, indent, lines)
	}
}

func (v reportView) nativeHeading(p *printer, indent, title string) {
	if v.markdown {
		p.f("\n**%s**\n", mdText(title))
	} else {
		p.f("\n%s%s\n", indent, title)
	}
}

func (v reportView) nativeLines(p *printer, indent string, lines []string) {
	p.f("\n")
	if v.markdown {
		mdCode(p, strings.Join(lines, "\n"))
	} else {
		p.commandLines(indent+"  ", lines)
	}
}

// matchedRequests places the client-side tuples next to the rule that decided them.
func (v reportView) matchedRequests(p *printer, indent string, requests []access.Scope) {
	if len(requests) == 0 {
		return
	}
	const caption = "命中流量"
	if len(requests) == 1 {
		line := accessScopeText(requests[0])
		if v.markdown {
			p.f("\n%s：%s\n", caption, mdText(line))
		} else {
			p.f("%s  %s：%s\n", indent, caption, line)
		}
		return
	}
	if v.markdown {
		p.f("\n%s\n\n", caption)
	} else {
		p.f("%s  %s\n", indent, caption)
	}
	const briefLimit = 64
	visible := len(requests)
	if !v.detail {
		visible = min(visible, briefLimit)
	}
	for _, req := range requests[:visible] {
		if v.markdown {
			p.f("- %s\n", mdText(accessScopeText(req)))
		} else {
			p.f("%s    %s\n", indent, accessScopeText(req))
		}
	}
	if visible < len(requests) {
		p.f("%s  共 %d 个命中范围，已列出前 %d 个。用 -v 或 --json 查看全部。\n", indent, len(requests), visible)
	}
}

func printBridgeChecks(p *printer, checks []access.BridgePolicyCheck, v reportView) {
	for _, c := range checks {
		title := c.Device + "：透明转发区域待确认"
		if v.markdown {
			p.f("\n### %s\n\n", mdText(title))
		} else {
			p.f("\n■ %s\n", title)
		}
		deviceProse(p, v.markdown, func(out *printer) {
			out.f("  %s\n", accessScopeText(c.Scope))
			if c.Policy != nil {
				out.f("  若流量从 %s 到 %s：%s。\n", c.From, c.To, firewallVerdict(*c.Policy))
			}
		})
		if c.Policy != nil {
			v.objects = newRuleObjectSet(nil)
			printExistingRules(p, *c.Policy, v)
		}
	}
}
