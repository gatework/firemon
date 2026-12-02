package cli

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/report"
	"github.com/gatework/netops/term"
)

type memberCheck struct {
	orderMember
	Snapshot   string          `json:"snapshot,omitempty"`
	Observed   string          `json:"observed,omitempty"`
	ObservedAt time.Time       `json:"observed_at,omitzero"`
	Receipt    *deploy.Receipt `json:"receipt,omitempty"`
	Verified   bool            `json:"verified"`
	Issues     []string        `json:"issues,omitempty"`
	firewall   *firemon.Firewall
	platform   bootstrap.Platform
}

type scopeCheck struct {
	Member      string                `json:"member"`
	Verdict     query.Verdict         `json:"policy_verdict,omitzero"`
	NAT         *design.NATIntent     `json:"requested_nat,omitempty"`
	NATVerified *bool                 `json:"nat_verified,omitempty"`
	NATIssue    string                `json:"nat_issue,omitempty"`
	Paths       []report.ObservedPath `json:"paths,omitempty"`
	Premises    []report.Premise      `json:"observed_premises,omitempty"`

	Traffic  string `json:"traffic,omitempty"`
	Cluster  string `json:"cluster"`
	Verified bool   `json:"verified"`
	Reason   string `json:"reason"`
}

type ticketCheck struct {
	orderRow
	PendingLines []int        `json:"pending_prerequisite_lines,omitempty"`
	Checks       []scopeCheck `json:"checks"`
	Verified     bool         `json:"verified"`
}

type orderCheck struct {
	At       time.Time     `json:"verified_at"`
	Verified bool          `json:"verified"`
	Members  []memberCheck `json:"members"`
	Rows     []ticketCheck `json:"tickets"`
}

func (row orderRow) verify(ctx context.Context, members map[string]*memberCheck, at time.Time, confirmed map[int]bool) ticketCheck {
	c := ticketCheck{orderRow: row, Verified: true}
	for _, h := range row.Hops {
		m := members[h.Cluster]
		if len(h.Intents) == 0 {
			c.Checks = append(c.Checks, scopeCheck{Cluster: h.Cluster, Member: m.Device.Label(), Reason: "缺少该跳的审阅范围"})
			c.Verified = false
		}
		for _, in := range h.Intents {
			check := m.checkAccess(ctx, in, at)
			c.Checks = append(c.Checks, check)
			c.Verified = c.Verified && m.Verified && check.Verified
		}
	}
	for _, s := range row.Inside {
		m := members[s.Cluster]
		c.Checks = append(c.Checks, scopeCheck{Cluster: s.Cluster, Member: m.Device.Label(), Traffic: s.Traffic, Verified: m.Verified, Reason: "原审阅清单登记为同侧流量（" + s.Zone + "），按成员配置指纹复核"})
		c.Verified = c.Verified && m.Verified
	}
	for _, line := range row.DependencyLines {
		if !confirmed[line] {
			c.PendingLines = append(c.PendingLines, line)
			c.Verified = false
		}
	}
	return c
}

func (m *memberCheck) checkReceipt(ctx context.Context, path string, journal deploy.ReceiptReader) {
	doc, err := loadOrderPlan(ctx, path)
	if err != nil {
		m.Issues = append(m.Issues, "设备方案无法读取或校验："+err.Error())
		return
	}
	if doc.Digest() != m.Digest || doc.Expected() != m.Expected || string(doc.Baseline()) != m.Device.Evidence.Fingerprint ||
		doc.Vendor() != m.Vendor || !sameMemberHost(doc.Target().Mgmt.String(), m.Device.Host) {
		m.Issues = append(m.Issues, "设备方案的目标、基线、摘要或预期配置与整单不符")
		return
	}
	if journal != nil {
		rc, found, err := deploy.PreviousReview(ctx, journal, doc)
		if found {
			m.Receipt = &rc
		}
		// PreviousReview returns the standalone snapshot error after validating the physical receipt.
		archiveOnly := err == deploy.ErrSnapshot && found && rc.Persistence == deploy.Confirmed && rc.Readback == deploy.Confirmed //nolint:errorlint // a joined execution failure still blocks the order
		if err != nil && !archiveOnly {
			m.Issues = append(m.Issues, "写入、回读或设备保存与提交证据尚未确认："+err.Error())
			return
		}
		if found {
			return
		}
	}
	m.Issues = append(m.Issues, "没有本次设备方案的执行回执")
}

func sameMemberHost(a, b string) bool {
	left, e1 := netip.ParseAddr(a)
	right, e2 := netip.ParseAddr(b)
	return e1 == nil && e2 == nil && left.Unmap() == right.Unmap()
}

func (m *memberCheck) checkAccess(ctx context.Context, in design.Intent, at time.Time) scopeCheck {
	src, dst, svc := in.Src.String(), in.Dst.String(), in.Service.String()
	if len(in.DstDomains) > 0 {
		dst = strings.Join(in.DstDomains, "、")
	}
	if len(in.Applications) > 0 {
		svc += " " + strings.Join(in.Applications, "、")
	}
	c := scopeCheck{Cluster: m.Cluster, Member: m.Device.Label(), Traffic: src + " → " + dst + " " + svc, NAT: in.NAT}
	if m.firewall == nil {
		c.Reason = "缺少可复核的运行配置"
		return c
	}
	planner := design.New(m.firewall, design.Options{Capabilities: m.platform.Capabilities, Now: func() time.Time { return at }})
	policy, natIssue, err := planner.ObserveAccess(ctx, in)
	if err != nil {
		c.Reason = zhReason(err.Error())
		return c
	}
	if in.NAT != nil && in.NAT.Mode != design.NATModeUnset {
		proven := natIssue == "" && policy != nil
		c.NATVerified = &proven
	}
	if natIssue != "" {
		c.NATIssue = zhReason(natIssue)
	}
	if policy != nil {
		c.Paths, c.Premises = report.ObservedAccess(m.Cluster, policy)
		c.Verdict = policy.Verdict
	}
	switch {
	case c.NATIssue != "":
		c.Reason = "申请的 NAT 尚待核验"
	case policy == nil:
		c.Reason = "缺少访问路径依据"
	case len(policy.UnknownZones) > 0:
		c.Reason = "运行配置缺少区域 " + strings.Join(policy.UnknownZones, "、")
	case policy.Incomplete:
		c.Reason = "查询预算仅覆盖部分流量"
	case policy.ZonesNeeded && (policy.Unplaced || in.Strict):
		c.Reason = "透明转发区域待核实"
	case !policy.Unrouted.IsEmpty():
		c.Reason = "目的地址缺少路由 " + policy.Unrouted.String()
	default:
		c.Verified = policy.Verdict == query.VerdictAllowed
		c.Reason = "访问" + text(verdictText, policy.Verdict, "待核实")
	}
	return c
}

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
		if m.Receipt != nil {
			p.f("  写入 %s　回读 %s　保存或提交 %s\n", text(deploymentPhaseText, m.Receipt.Writes, string(m.Receipt.Writes)), text(deploymentPhaseText, m.Receipt.Readback, string(m.Receipt.Readback)), text(deploymentPhaseText, m.Receipt.Persistence, string(m.Receipt.Persistence)))
		}
		for _, s := range m.Issues {
			p.f("  %s\n", term.SingleLine(s))
		}
	}
	for _, row := range r.Rows {
		t := row.Ticket
		p.f("\n%s　%s → %s　%s　%s\n", term.SingleLine(cmp.Or(t.ID, fmt.Sprintf("第 %d 行", t.Line))), term.SingleLine(t.Src), term.SingleLine(t.Dst), term.SingleLine(t.Service), label(row.Verified))
		if len(row.Premises) > 0 {
			p.f("  审阅前提 %s\n", term.SingleLine(premisesShort(row.Premises)))
		}
		if len(row.DependsOn) > 0 {
			p.f("  前序工单 %s\n", term.SingleLine(strings.Join(row.DependsOn, "、")))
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
	p.f("  %s　%s　%s\n", term.SingleLine(cmp.Or(c.Member, c.Cluster)), term.SingleLine(c.Traffic), term.SingleLine(c.Reason))
	if n := c.NAT; n != nil {
		target := ""
		if n.Address.IsValid() {
			target = " " + n.Address.String()
		}
		if n.Port != 0 {
			target += " 端口 " + itoa(int(n.Port))
		}
		if n.Interface != "" {
			target += " 出接口 " + term.SingleLine(n.Interface)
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
		p.f("    %s\n", term.SingleLine(c.NATIssue))
	}
	for _, path := range c.Paths {
		printObservedPath(p, path)
	}
	if len(c.Premises) > 0 {
		p.f("    运行配置判定前提 %s\n", term.SingleLine(premisesShort(c.Premises)))
	}
}

func printObservedPath(p *printer, path report.ObservedPath) {
	p.f("    %s → %s\n", term.SingleLine(path.From), term.SingleLine(path.To))
	if path.AfterDNAT != nil {
		p.f("      入站 %s\n      转换后 %s\n", path.Arrival, *path.AfterDNAT)
	}
	for _, n := range path.NAT {
		if n.Uncertain {
			p.f("      NAT 规则 %s 可能命中，转换待核实\n", term.SingleLine(n.Rule))
		} else {
			p.f("      %s %s　%s\n", text(natSideText, n.Side, n.Side.String()), term.SingleLine(n.Rule), term.SingleLine(n.Translated))
		}
	}
	for _, d := range path.Decisions {
		if len(d.Possible) > 0 {
			p.f("      可能命中策略 %s\n", term.SingleLine(strings.Join(d.Possible, "、")))
		}
		p.f("      %s　%s　%s\n", outcomeMark(d.Outcome), term.SingleLine(decisionLabel(d)), term.SingleLine(d.Traffic))
	}
}
