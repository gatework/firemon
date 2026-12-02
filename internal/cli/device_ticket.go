package cli

import (
	"strings"

	"github.com/gatework/firemon/report"
)

// printDeviceWorkflow keeps the decision, native snapshot and executable change
// together, with the same ordering in terminal output and Markdown tickets.
func printDeviceWorkflow(p *printer, f report.Firewall, v reportView) {
	if v.detail {
		v.objects = newRuleObjectSet(f.Plan)
	}
	deviceProse(p, v.markdown, func(out *printer) {
		if v.detail {
			printFirewallDetails(out, f, v)
			return
		}
		if note := runningSaveWarning(report.Device(f).Evidence); note != "" {
			out.f("  配置依据：%s\n", note)
		}
		for _, conflict := range f.ZoneConflicts {
			out.f("  %s\n", zoneConflictText(conflict))
		}
	})
	printExistingRules(p, f, v)
	p.f("\n")
	deviceProse(p, v.markdown, func(out *printer) {
		if v.detail {
			printAction(out, f, v)
		} else {
			briefChange(out, f, v)
		}
	})
	if !f.Plan.Ready() {
		return
	}
	if v.needsReview {
		deviceProse(p, v.markdown, func(out *printer) { out.f("  整单仍需复核，暂不提供执行和回退命令。\n") })
		return
	}
	label := firewallLabel(f)
	for _, script := range f.Scripts {
		v.nativeBlock(p, "  ", "变更命令："+label+"（配置模式，按序执行）", script.Commands)
		v.nativeBlock(p, "  ", "回退命令："+label+"（变更已完整执行后，按序执行）", script.Rollback)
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
	if len(lines) > 0 {
		if v.markdown {
			p.f("\n**%s**\n\n", mdText(title))
			mdCode(p, strings.Join(lines, "\n"))
		} else {
			p.commandBlock(indent, title, lines)
		}
	}
}
