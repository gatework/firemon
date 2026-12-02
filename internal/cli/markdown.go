package cli

import (
	"io"
	"strings"

	"github.com/gatework/firemon/report"
)

// printMarkdown writes the report as Markdown to paste into a ticket: the
// conclusion, premises, a table of the flows, and per firewall the rules
// to add or modify, the risks, the commands and their rollback.
func printMarkdown(w io.Writer, result searchReport, v reportView) error {
	rep := result.Report
	p := &printer{w: w}
	labels := deviceLabels(rep)
	p.f("**结论**：%s%s\n", mdText(result.conclusion(v.dependsOn...)), flowSummary(rep.Flows))
	for _, line := range publicationLines(rep.Flows) {
		p.f("\n%s\n", mdText(line))
	}
	if msg := excludedText(rep.Excluded); msg != "" {
		p.f("\n%s\n", mdText(cut(msg, v.verbose)))
	}
	for _, name := range rep.ZonesNeeded {
		p.f("\n%s\n", mdText(zonesHint(name, rep, v.single)))
	}
	for _, gap := range rep.UnlocatedDomains {
		p.f("\n%s\n", mdText(domainGapText(gap)))
	}
	if len(rep.Premises) > 0 {
		if v.detail {
			p.f("\n**前提**\n\n")
			for _, pr := range rep.Premises {
				p.f("- %s\n", mdText(cut(premiseText(pr, labels, v.verbose), v.verbose)))
			}
		} else {
			p.f("\n**前提**：%s\n", mdText(premisesShort(rep.Premises)))
		}
	}
	mdFlows(p, rep)
	for _, f := range rep.Firewalls {
		var evidence strings.Builder
		device := &printer{w: &evidence}
		if v.detail {
			v.flows = true // the Markdown flow table already identifies the deciding rules
			printFirewallDetails(device, f, v)
		} else {
			for _, conflict := range f.ZoneConflicts {
				device.f("%s\n", zoneConflictText(conflict))
			}
			printExistingRules(device, f)
			briefChange(device, f)
		}
		p.f("\n### %s\n\n%s  \n", mdText(firewallLabel(f)), mdText(firewallVerdict(f)))
		body := strings.TrimSpace(evidence.String())
		if v.verbose {
			mdCode(p, body)
		} else {
			for line := range strings.SplitSeq(body, "\n") {
				if line = strings.TrimSpace(line); line != "" {
					p.f("%s  \n", mdText(line))
				}
			}
		}
	}
	input := rep.Notes
	if !v.verbose {
		input = warningNotes(input)
	}
	if len(input) > 0 {
		var notes strings.Builder
		printNotes(&printer{w: &notes}, input)
		p.f("\n### 输入说明\n\n")
		mdCode(p, strings.TrimSpace(notes.String()))
	}
	return p.err
}

// mdCell makes text safe in a Markdown table cell.
func mdCell(s string) string {
	return strings.NewReplacer("|", "\\|", "\n", "<br>").Replace(s)
}

// mdText keeps text from being read as Markdown markup.
func mdText(s string) string {
	return strings.NewReplacer("*", "\\*", "_", "\\_", "`", "\\`").Replace(s)
}

// mdFlows writes the flows as a table, a row per firewall each crosses,
// in the columns of the brief answer.
func mdFlows(p *printer, rep report.Report) {
	if len(rep.Flows) == 0 {
		return
	}
	p.f("\n| # | 源 | 目的 | 服务 | 防火墙 | 区域 | 命中策略 | 结果 |\n|---|---|---|---|---|---|---|---|\n")
	for i, f := range rep.Flows {
		first := []string{itoa(i + 1), anyAddrText(f.Src), anyAddrText(f.Dst), flowServiceText(f)}
		hops := f.PolicyHops()
		if len(hops) == 0 {
			fw, result := "—", text(flowStatusText, f.Status, f.Status.String())
			if f.Inside != nil {
				fw, result = f.Inside.Cluster+"（"+f.Inside.Zone+" 内）", "不经过防火墙"
			}
			mdRow(p, append(first, fw, "", "", result))
			continue
		}
		for j, h := range hops {
			row := []string{"", "", "", ""}
			if j == 0 {
				row = first
			}
			rule, result := hopDecisions(h), currentFlow(f)
			if pub := f.Publication; pub != nil {
				label := "当前公网路径 ACL"
				if len(pub.BackendHops) > 0 {
					label = "后端 ACL"
				}
				rule = label + " " + rule
			}
			mdRow(p, append(row, h.Device.Label(), zonePair(h.From, h.To), rule, result))
		}
	}
}

func mdRow(p *printer, cells []string) {
	for i, c := range cells {
		cells[i] = mdCell(c)
	}
	p.f("| %s |\n", strings.Join(cells, " | "))
}

// mdCode keeps vendor text literal, even when a configuration contains a fence.
func mdCode(p *printer, lines string) {
	fence := "```"
	for strings.Contains(lines, fence) {
		fence += "`"
	}
	p.f("%stext\n%s\n%s\n", fence, lines, fence)
}
