package cli

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/planfile"
)

// batch answers every ticket of --file in order. On a firewall several
// tickets change, each is designed on the configuration the verified
// plans before it leave: their objects are reused and their rule IDs do
// not collide. The summary comes first, then each ticket in full.
func (o *options) batch(cmd *cobra.Command, f checkFlags, format string, inv *inventory.Inventory, platforms map[string]bootstrap.Platform, inputs intake.Options) error {
	tickets, err := readTickets(cmd.Context(), f.file)
	if err != nil {
		return err
	}
	fixed, _, err := inv.At(f.evaluatedAt)
	if err != nil {
		return err
	}
	results, err := o.reviewTickets(cmd, f, fixed, platforms, inputs, tickets)
	if err != nil {
		return err
	}
	exit := batchExit(results)
	if f.plan {
		dir := f.planOut
		if _, invalid := errors.AsType[*usageError](exit); invalid {
			dir = ""
		}
		if err := o.prepareBatch(cmd, dir, fixed, platforms, results); err != nil {
			return err
		}
	}
	if err := o.writeBatch(cmd, format, results, f.view(o.single())); err != nil {
		return err
	}
	return exit
}

// Recompute every dependent decision on the original inventory after a
// withdrawal. No ticket may rely on an object or rule that will not be sent.
func (o *options) reviewTickets(cmd *cobra.Command, f checkFlags, inv *inventory.Inventory, platforms map[string]bootstrap.Platform, inputs intake.Options, tickets []ticket) ([]ticketResult, error) {
	held := make([]access.ReviewIssue, len(tickets))
	for pass := 0; ; pass++ {
		results, err := o.evaluateTickets(cmd, f, inv, platforms, inputs, tickets, held)
		if err != nil || !f.plan || !errors.Is(batchExit(results), errUndecided) {
			return results, err
		}
		reports := make([]*access.Assessment, len(results))
		for i, r := range results {
			reports[i] = &r.Report.Assessment
		}
		issues, err := access.ReviewBatchContext(cmd.Context(), reports)
		if err != nil {
			return nil, err
		}
		changed := false
		for i, issue := range issues {
			if issue.Code != "" && held[i].Code == "" {
				held[i] = issue
				changed = true
			}
		}
		if !changed {
			return results, nil
		}
		// A new interaction after a second replay means isolation could not
		// be proved. Return the original policy observations without scripts.
		if pass >= 2 {
			for i := range held {
				if held[i].Code == "" {
					held[i] = access.ReviewIssue{Code: access.MergedPlanCoverage}
				}
			}
			return o.evaluateTickets(cmd, f, inv, platforms, inputs, tickets, held)
		}
	}
}

func (o *options) evaluateTickets(cmd *cobra.Command, f checkFlags, inv *inventory.Inventory, platforms map[string]bootstrap.Platform, inputs intake.Options, tickets []ticket, held []access.ReviewIssue) ([]ticketResult, error) {
	results := make([]ticketResult, 0, len(tickets))
	history := newBatchHistory()
	for i, t := range tickets {
		if err := cmd.Context().Err(); err != nil {
			return nil, err
		}
		tf := f
		tf.src, tf.dst, tf.service = t.Src, t.Dst, t.Service
		tf.name, tf.application = t.ID, t.Application
		tf.fromZone, tf.toZone = firstOf(t.FromZone, f.fromZone), firstOf(t.ToZone, f.toZone)
		tf.until, tf.description = firstOf(t.Until, f.until), firstOf(t.Description, f.description)
		fws := clusterFirewalls(inv)
		a, err := o.answer(cmd, tf, inv, platforms, fws, inputs)
		res := ticketResult{Ticket: t}
		if err != nil {
			if _, usage := errors.AsType[*usageError](err); !usage {
				return nil, fmt.Errorf("工单 %s（第 %d 行）：%w", t.ID, t.Line, err)
			}
			res.Error = err.Error()
		} else {
			res.Report = &a.rep
			res.DependsOn, res.DependencyLines = history.dependencies(a)
			if issue := held[i]; issue.Code != "" {
				a.rep.Assessment = a.rep.Withheld(issue)
				a.rep.ReviewReason = issueText(a.rep.Assessment.ReviewReason)
			} else if len(a.plans) > 0 {
				history.record(a.rep.Assessment, t, res.DependencyLines)
				inv, err = inv.AppliedContext(cmd.Context(), a.plans)
				if err != nil {
					return nil, err
				}
			}
		}
		results = append(results, res)
	}
	if err := cmd.Context().Err(); err != nil {
		return nil, err
	}
	return results, nil
}

// prepareBatch replays the verified rows against the original member baseline.
// The same combined script serves the terminal, JSON and the portable approval.
func (o *options) prepareBatch(cmd *cobra.Command, dir string, inv *inventory.Inventory, platforms map[string]bootstrap.Platform, results []ticketResult) error {
	if dir == "" {
		return o.stageBatch(cmd, "", inv, platforms, results)
	}
	return o.publishSearch(cmd, dir, results, func(quiet *options, stage string) error {
		return quiet.stageBatch(cmd, stage, inv, platforms, results)
	})
}

func (o *options) stageBatch(cmd *cobra.Command, dir string, inv *inventory.Inventory, platforms map[string]bootstrap.Platform, results []ticketResult) error {
	members := batchMembers(results)
	partial := dir != "" && slices.ContainsFunc(results, func(row ticketResult) bool { return row.Report != nil && row.Report.NeedsReview })
	for _, cluster := range inv.Clusters() {
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		m := members[cluster]
		if m == nil || len(m.changed) == 0 {
			continue
		}
		target := reviewTarget(inv, platforms, cluster)
		combined := design.Merge(m.plans...)
		if err := design.VerifyPartsContext(cmd.Context(), target.Firewall, combined, m.intents, o.deps.Now()); err != nil {
			return fmt.Errorf("复核 %s 的批量方案：%w", cluster, err)
		}
		script, err := target.Platform.Render(combined)
		if err != nil {
			return fmt.Errorf("%s 生成批量变更命令：%w", cluster, err)
		}
		var segment *planfile.PartialOrder
		if partial {
			segment, err = orderSegment(cluster, results)
			if err != nil {
				return err
			}
		}
		path, err := o.exportMember(cmd, dir, target, combined, segment)
		if err != nil {
			return err
		}
		for _, r := range m.changed {
			r.Artifact = path
		}
		m.changed[0].Scripts = []design.Script{script}
		if len(results) > 1 {
			m.changed[0].ScriptTicketLines = m.lines
		}
	}
	if dir == "" {
		return nil
	}
	return o.exportOrder(cmd, dir, inv, platforms, results)
}

type memberBatch struct {
	plans   []*design.Plan
	intents []design.Intent
	changed []*access.ClusterAssessment
	lines   []int
}

// Unchanged but verified rows also contribute proofs for the final configuration.
func batchMembers(results []ticketResult) map[string]*memberBatch {
	members := make(map[string]*memberBatch)
	for _, row := range results {
		if row.Report == nil {
			continue
		}
		for i := range row.Report.Firewalls {
			r := &row.Report.Firewalls[i]
			r.Scripts = nil
			p := r.Plan
			if !access.VerifiedMemberPlan(p) {
				continue
			}
			m := members[r.Cluster]
			if m == nil {
				m = &memberBatch{}
				members[r.Cluster] = m
			}
			m.plans = append(m.plans, p)
			for _, step := range p.Steps() {
				m.intents = append(m.intents, step.Intent)
			}
			if p.Ready() {
				m.changed = append(m.changed, r)
				m.lines = append(m.lines, row.Ticket.Line)
			}
		}
	}
	return members
}

func firstOf(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// clusterFirewalls maps each cluster to the firewall it is evaluated on.
func clusterFirewalls(inv *inventory.Inventory) map[string]*firemon.Firewall {
	out := map[string]*firemon.Firewall{}
	for _, name := range inv.Clusters() {
		out[name] = inv.Firewall(name)
	}
	return out
}

// batchExit classifies invalid inputs before review requests and verified changes.
func batchExit(results []ticketResult) error {
	var worst error
	for _, r := range results {
		if r.Report == nil {
			return &usageError{fmt.Errorf("工单 %s（第 %d 行）输入无效：%s", r.Ticket.ID, r.Ticket.Line, r.Error)}
		}
		if r.Report.NeedsReview {
			worst = errUndecided
		} else if worst == nil {
			worst = r.Report.exit()
		}
	}
	return worst
}

// writeBatch writes the summary table and each ticket.
func (o *options) writeBatch(cmd *cobra.Command, format string, results []ticketResult, base reportView) error {
	if format == formatJSON {
		return o.writeReadResult(cmd, results)
	}
	p := &printer{w: cmd.OutOrStdout()}
	base.markdown = format == formatMarkdown
	printBatchSummary(p, results, base)
	if p.err != nil {
		return p.err
	}
	for _, r := range results {
		if r.Report == nil {
			continue
		}
		view := base
		view.dependsOn = r.DependsOn
		view.suppressScripts = true
		if base.markdown {
			p.f("\n---\n\n# 工单 %s\n\n", r.Ticket.ID)
		} else {
			p.f("\n==================== 工单 %s（第 %d 行） ====================\n", r.Ticket.ID, r.Ticket.Line)
		}
		if p.err != nil {
			return p.err
		}
		if err := o.writeReport(cmd, format, *r.Report, view); err != nil {
			return err
		}
	}
	printBatchScripts(p, results, base)
	return p.err
}

func printBatchSummary(p *printer, results []ticketResult, base reportView) {
	if base.markdown && base.access {
		p.f("## 批量访问查询（%d 单）\n\n| 工单 | 请求 | 当前策略结论 |\n|---|---|---|\n", len(results))
	} else if base.markdown {
		p.f("## 批量工单汇总（%d 单）\n\n| 工单 | 请求 | 结论 | 变更 |\n|---|---|---|---|\n", len(results))
	} else {
		p.f("批量工单汇总（%d 单）：\n", len(results))
	}
	for _, r := range results {
		t := r.Ticket
		request := t.Src + " → " + t.Dst + " " + t.Service
		verdict := "工单输入无效：" + r.Error
		fields := []string{t.ID, request}
		if r.Report != nil {
			view := base
			view.dependsOn = r.DependsOn
			verdict = view.summary(*r.Report)
		}
		fields = append(fields, verdict)
		if !base.access {
			change := "-"
			if r.Report != nil {
				change = changeSummary(*r.Report)
			}
			fields = append(fields, change)
		}
		if base.markdown {
			mdRow(p, fields)
		} else {
			p.f("  %-16s %s\n      %s\n", t.ID, request, strings.Join(fields[2:], "  "))
		}
	}
}

func printBatchScripts(p *printer, results []ticketResult, base reportView) {
	scriptsStarted := false
	for _, row := range results {
		if row.Report == nil {
			continue
		}
		for _, fw := range row.Report.Firewalls {
			if len(fw.Scripts) > 0 {
				if !scriptsStarted {
					if base.markdown {
						p.f("\n---\n\n# 按设备合并的命令\n")
					} else {
						p.f("\n按设备合并的命令\n")
					}
					scriptsStarted = true
				}
				printDeviceScripts(p, fw, base)
			}
		}
	}
}

// changeSummary says what a report's plans change, device by device.
func changeSummary(rep searchReport) string {
	var parts []string
	for _, f := range rep.Firewalls {
		add, mod := 0, 0
		for _, pr := range f.Planned {
			if pr.Kind == "add" {
				add++
			} else {
				mod++
			}
		}
		what := ""
		if add > 0 {
			what = "新增 " + itoa(add) + " 条"
		}
		if mod > 0 {
			what = strings.TrimSpace(what + " 修改 " + itoa(mod) + " 条")
		}
		if f.Plan != nil && f.Plan.Verified && f.Plan.NAT != nil && f.Plan.NAT.Status == design.NATStatusAdded {
			what = strings.TrimSpace(what + " 新增 NAT 规则")
		}
		if what != "" {
			parts = append(parts, firewallLabel(f)+" "+what)
		}
	}
	if len(parts) > 0 {
		return strings.Join(parts, "；")
	}
	if rep.NeedsReview {
		return "待确认后决定变更"
	}
	if rep.exit() != nil {
		return "尚未生成变更方案"
	}
	return "无需变更"
}
