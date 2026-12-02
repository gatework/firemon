package cli

import (
	"cmp"
	"slices"
	"strings"

	"github.com/gatework/firemon/report"
)

// printDeviceWorkflow keeps the decision, native snapshot and executable change
// together, with the same ordering in terminal output and Markdown tickets.
func printDeviceWorkflow(p *printer, f report.Firewall, v reportView) {
	deviceProse(p, v.markdown, func(out *printer) {
		if v.detail {
			printFirewallDetails(out, f, v)
			return
		}
		if source := configurationEvidence(report.Device(f)); source != "" {
			out.f("  配置依据：%s\n", source)
		}
		if line := haLine(f); line != "" {
			out.f("  %s\n", line)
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
			briefChange(out, f)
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
		nativeBlock(p, v.markdown, "变更命令："+label+"（配置模式，按序执行）", script.Commands)
		nativeBlock(p, v.markdown, "回退命令："+label+"（变更已完整执行后，按序执行）", script.Rollback)
	}
	if len(f.Scripts) > 0 {
		deviceProse(p, v.markdown, func(out *printer) {
			out.f("\n  人工执行时，先核对变更或回退结果，再按设备流程提交或保存配置。\n")
		})
	}
}

// A compact review keeps decoded references and effective defaults next to the native rule.
func printSnapshotSummary(p *printer, r report.RuleDetail) {
	printRuleHeader(p, r)
	when := timeBound(r)
	if when != "" {
		when += "（限时策略）"
	}
	p.f("    区域：%s → %s  应用：%s\n    时间：%s  日志：%s\n",
		zoneList(r.From), zoneList(r.To), cmp.Or(strings.Join(r.Applications, "、"), "任意"), cmp.Or(when, "永久"), strings.TrimPrefix(logText(r.Log), "日志 "))
	for _, field := range []struct {
		label   string
		objects []report.Object
		negate  bool
	}{
		{"源地址", r.Source, r.NegateSource}, {"目的地址", r.Destination, r.NegateDest}, {"服务", r.Services, false},
	} {
		if len(field.objects) == 1 && !field.negate && builtinAny(field.objects[0]) {
			continue
		}
		if slices.ContainsFunc(field.objects, func(o report.Object) bool { return o.Name != "" }) {
			p.f("    %s：%s\n", field.label, reviewObjects(field.objects, field.negate))
		}
	}
	printRuleConditions(p, r)
}

func builtinAny(o report.Object) bool {
	if !strings.EqualFold(o.Name, "any") {
		return false
	}
	return slices.Equal(o.Values, []string{"any"}) || (len(o.Values) == 2 && slices.Contains(o.Values, "0.0.0.0/0") && slices.Contains(o.Values, "::/0"))
}

// deviceProse escapes operator-readable lines while native configuration stays literal.
func deviceProse(p *printer, markdown bool, write func(*printer)) {
	if !markdown {
		write(p)
		return
	}
	var buffer strings.Builder
	write(&printer{w: &buffer})
	for line := range strings.SplitSeq(buffer.String(), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			p.f("%s  \n", mdText(line))
		}
	}
}

func nativeBlock(p *printer, markdown bool, title string, lines []string) {
	if len(lines) == 0 {
		return
	}
	body := strings.Join(lines, "\n")
	if markdown {
		p.f("\n**%s**\n\n", mdText(title))
		mdCode(p, body)
	} else {
		p.f("\n  %s\n\n%s\n", title, body)
	}
}
