package cli

import (
	"cmp"
	"fmt"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/design"
	"github.com/gatework/netops/v2/term"
)

func (r orderCheck) print(cmd *cobra.Command) error {
	p := &printer{w: cmd.OutOrStdout()}
	label := func(ok bool) string {
		if ok {
			return "已核实"
		}
		return "待核验"
	}
	p.f("整单复核　%s\n", label(r.Verified))
	for _, m := range r.Members {
		p.f("\n%s　%s\n  基线 %.16s　预期 %.16s\n", term.SingleLine(m.Device.Label()), label(m.Verified), m.Device.Evidence.Fingerprint, m.Expected)
		if m.Observed != "" {
			p.f("  观测 %.16s　%s　%s\n", m.Observed, m.ObservedAt.Format(time.RFC3339), m.Snapshot)
		}
		if m.ArchiveRecovered {
			p.f("  环境归档已由该成员后续采集补证，原执行回执保留当时的发布结果\n")
		}
		if m.Receipt != nil {
			p.f("  写入 %s　回读 %s　保存或提交 %s\n", deploymentPhase(m.Receipt.Writes), deploymentPhase(m.Receipt.Readback), deploymentPhase(m.Receipt.Persistence))
		}
		for _, s := range m.Issues {
			p.f("  %s\n", s)
		}
	}
	for _, row := range r.Rows {
		t := row.Ticket
		p.f("\n%s　%s → %s　%s　%s\n", cmp.Or(t.ID, fmt.Sprintf("第 %d 行", t.Line)), t.Src, t.Dst, t.Service, label(row.Verified))
		if len(row.Premises) > 0 {
			p.f("  审阅前提 %s\n", premisesShort(row.Premises))
		}
		if len(row.DependsOn) > 0 {
			p.f("  前序工单 %s\n", strings.Join(row.DependsOn, "、"))
		}
		if len(row.PendingLines) > 0 {
			p.f("  待核验的前序工单行 %v\n", row.PendingLines)
		}
		for _, c := range row.Checks {
			c.print(p)
		}
	}
	return p.err
}

func (c scopeCheck) print(p *printer) {
	p.f("  %s　%s　%s\n", cmp.Or(c.Member, c.Cluster), c.Traffic, c.Reason)
	if n := c.NAT; n != nil {
		target := ""
		if n.Address.IsValid() {
			target = " " + n.Address.String()
		}
		if n.Port != 0 {
			target += " 端口 " + itoa(int(n.Port))
		}
		if n.Interface != "" {
			target += " 出接口 " + n.Interface
		}
		switch n.Mode {
		case design.NATModeSource:
			p.f("    申请源转换%s\n", target)
		case design.NATModeDestination:
			p.f("    申请目的转换%s\n", target)
		case design.NATModeStatic:
			p.f("    申请静态映射%s\n", target)
		case design.NATModeUnset:
		}
	}
	if c.NATIssue != "" {
		p.f("    %s\n", c.NATIssue)
	}
	for _, path := range c.Paths {
		printObservedPath(p, path)
	}
	if len(c.Premises) > 0 {
		p.f("    运行配置判定前提 %s\n", premisesShort(c.Premises))
	}
}

func printObservedPath(p *printer, path access.ObservedPath) {

	p.f("    %s", zonePair(path.From, path.To))
	if path.VirtualRouter != "" {
		p.f("　虚拟路由器 %s", path.VirtualRouter)
	}
	p.f("\n")
	if path.AfterDNAT != nil {
		p.f("      入站  %s\n      转换后  %s\n", trafficText(path.Arrival.String()), trafficText(path.AfterDNAT.String()))
	}
	for _, n := range path.NAT {
		if n.Uncertain {
			p.f("      NAT 规则 %s 可能命中，转换待核实\n", n.RuleID)
			continue
		}
		table := ""
		if n.VirtualRouter != "" && n.VirtualRouter != path.VirtualRouter {
			table = "　虚拟路由器 " + n.VirtualRouter
		}
		if n.Exempt {
			p.f("      NAT 豁免 %s（第 %d 条）　%s%s\n", n.RuleID, n.RuleNumber, trafficText(n.Traffic), table)
			continue
		}
		p.f("      %s %s（第 %d 条）　%s%s\n", text(natSideText, n.Side, n.Side.String()), n.RuleID, n.RuleNumber, n.Translated, table)
	}
	for _, d := range path.Decisions {
		if len(d.Possible) > 0 {
			p.f("      %s　可能命中策略 %s；后续判定 %s　%s\n", outcomeMark(d.Outcome), strings.Join(d.Possible, "、"), decisionLabel(d), trafficText(d.Traffic))
			continue
		}
		label := decisionLabel(d)
		if d.RuleID != "" {
			label = outcomeMark(d.Outcome) + "　" + label
		}
		p.f("      %s　%s\n", label, trafficText(d.Traffic))
	}
}
