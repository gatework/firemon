package cli

import (
	"io"
	"strings"

	"github.com/gatework/firemon/access"
)

// printMarkdown writes the report as Markdown to paste into a ticket: the
// conclusion, premises, a table of the flows, and per firewall the rules
// to add or modify, the risks, the commands and their rollback.
func printMarkdown(w io.Writer, result searchReport, v reportView) error {
	v.markdown = true
	if !v.detail {
		return printBrief(w, result, v)
	}
	v.partial = result.NeedsReview
	rep := result.displayedReport()
	p := &printer{w: w}
	labels := deviceLabels(rep)
	p.f("**结论**：%s\n", mdText(v.summary(result)))
	printDecisionDetails(p, result, true)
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
		p.f("\n**前提**\n\n")
		for _, pr := range rep.Premises {
			p.f("- %s\n", mdText(cut(premiseText(pr, labels, v.verbose), v.verbose)))
		}
	}
	if !v.access {
		deviceProse(p, true, func(out *printer) { printPendingScopes(out, rep) })
	}
	v.flows = flowTable(rep) || v.access || v.verbose && len(rep.Flows) > 0
	if v.verbose {
		mdFlows(p, rep)
	} else if v.flows {
		printAccessRows(p, rep, true)
	}
	for _, f := range rep.Firewalls {
		printFirewall(p, f, v)
	}
	printBridgeChecks(p, result.BridgeChecks, v)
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
func mdFlows(p *printer, rep access.Assessment) {
	if len(rep.Flows) == 0 {
		return
	}
	p.f("\n| # | 源 | 目的 | 服务 | 防火墙 | 区域 | 命中策略 | 整条流结果 |\n|---|---|---|---|---|---|---|---|\n")
	for i, f := range rep.Flows {
		first := []string{itoa(flowNumber(rep, i)), anyAddrText(f.Src), anyAddrText(f.Dst), flowServiceText(f)}
		hops := f.PolicyHops()
		if len(hops) == 0 {
			fw, result := "—", currentFlow(f)
			if f.Inside != nil {
				fw, result = f.Inside.Cluster+"（"+f.Inside.Zone+" 内）", "不经过防火墙"
			}
			mdRow(p, append(first, fw, "", "", result))
			continue
		}
		row, result := first, currentFlow(f)
		for _, h := range hops {
			for _, path := range hopZoneRows(h) {
				rule := mdDecision(f, path)
				mdRow(p, append(row, path.EvaluatedMember.Label(), zonePair(path.From, path.To), rule, result))
				row, result = []string{"", "", "", ""}, ""
			}
		}
	}
}

func mdDecision(f access.Flow, h access.Hop) string {
	rule := hopDecisions(h)
	if pub := f.Publication; pub != nil {
		label := "当前公网路径 ACL"
		if len(pub.BackendHops) > 0 {
			label = "后端 ACL"
		}
		rule = label + " " + rule
	}
	return rule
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
