package cli

import (
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/report"
)

// ticket is one row of a batch file: an access request with its ticket
// number, which names the rules designed for it.
type ticket struct {
	Line        int    `json:"line"`
	ID          string `json:"ticket"`
	Src         string `json:"src"`
	Dst         string `json:"dst"`
	Service     string `json:"service"`
	FromZone    string `json:"from_zone,omitempty"`
	ToZone      string `json:"to_zone,omitempty"`
	Until       string `json:"until,omitempty"`
	Description string `json:"description,omitempty"`
}

// ticketResult is a ticket answered, or why it could not be.
type ticketResult struct {
	Ticket ticket        `json:"ticket"`
	Report *searchReport `json:"report,omitempty"`
	Error  string        `json:"error,omitempty"`
	// DependsOn names the prior changes used by this ticket's verdict or plan.
	DependsOn []string `json:"depends_on,omitempty"`
	fws       map[string]*firemon.Firewall
}

// readTickets reads a CSV batch file: ticket, source, destination,
// service, then optional source zone, destination zone, end of access and
// description. A first row naming the columns is skipped; so are blank
// rows and rows starting with #.
func readTickets(path string) ([]ticket, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, &usageError{fmt.Errorf("读取批量文件 %s 失败：%w", path, err)}
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.FieldsPerRecord, r.TrimLeadingSpace, r.Comment = -1, true, '#'
	var out []ticket
	first := true
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, &usageError{fmt.Errorf("读取批量文件 %s：%w", path, err)}
		}
		for i := range rec {
			rec[i] = strings.TrimSpace(strings.TrimPrefix(rec[i], "\uFEFF"))
		}
		if len(rec) == 0 || strings.Join(rec, "") == "" {
			continue
		}
		isHeader := first && header(rec[0])
		first = false
		if isHeader {
			continue
		}
		line, _ := r.FieldPos(0)
		if len(rec) < 4 || len(rec) > 8 {
			return nil, &usageError{fmt.Errorf("批量文件 %s 第 %d 行有 %d 列，应有 4 至 8 列；含逗号的字段须用双引号括起", path, line, len(rec))}
		}
		t := ticket{Line: line, ID: rec[0], Src: rec[1], Dst: rec[2], Service: rec[3]}
		for i, dst := range []*string{&t.FromZone, &t.ToZone, &t.Until, &t.Description} {
			if len(rec) > 4+i {
				*dst = rec[4+i]
			}
		}
		out = append(out, t)
	}
	if len(out) == 0 {
		return nil, &usageError{fmt.Errorf("批量文件 %s 没有工单", path)}
	}
	return out, nil
}

// header reports a first cell that names the ticket column.
func header(cell string) bool {
	low := strings.ToLower(cell)
	return cell == "工单号" || cell == "工单" || cell == "工单编号" || low == "ticket" || low == "id" || low == "no" || cell == "编号"
}

// batch answers every ticket of --file in order. On a firewall several
// tickets change, each is designed on the configuration the verified
// plans before it leave: their objects are reused and their rule IDs do
// not collide. The summary comes first, then each ticket in full.
func (o *options) batch(cmd *cobra.Command, f checkFlags, format string, inv *inventory.Inventory, platforms map[string]bootstrap.Platform, inputs intake.Options) error {
	tickets, err := readTickets(f.file)
	if err != nil {
		return err
	}
	baseline := inv
	results := make([]ticketResult, 0, len(tickets))
	history := batchHistory{rules: make(map[batchRule][]priorRule), nat: make(map[batchNAT]ticket)}
	for _, t := range tickets {
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		tf := f
		tf.src, tf.dst, tf.service = t.Src, t.Dst, t.Service
		tf.name = t.ID
		tf.fromZone, tf.toZone = firstOf(t.FromZone, f.fromZone), firstOf(t.ToZone, f.toZone)
		tf.until, tf.description = firstOf(t.Until, f.until), firstOf(t.Description, f.description)
		fws := clusterFirewalls(inv)
		a, err := o.answer(cmd, tf, inv, platforms, fws, inputs)
		res := ticketResult{Ticket: t}
		if f.verbosity > 0 && format != formatJSON {
			res.fws = fws
		}
		if err != nil {
			if _, usage := errors.AsType[*usageError](err); !usage {
				return fmt.Errorf("工单 %s（第 %d 行）：%w", t.ID, t.Line, err)
			}
			res.Error = err.Error()
		} else {
			res.Report = &a.rep
			res.DependsOn = history.dependencies(a)
			if !a.rep.NeedsReview {
				history.record(a.rep.Report, t)
				inv, err = inv.Applied(a.plans)
				if err != nil {
					return err
				}
			}
		}
		results = append(results, res)
	}
	if err := cmd.Context().Err(); err != nil {
		return err
	}
	exit := batchExit(results)
	if f.planOut != "" && (exit == nil || errors.Is(exit, errNotAllowed)) {
		if err := o.exportBatch(cmd, f.planOut, baseline, platforms, results); err != nil {
			return err
		}
	}
	if err := o.writeBatch(cmd, format, results, reportView{detail: f.verbosity >= 1, verbose: f.verbosity >= 2, single: o.single()}); err != nil {
		return err
	}
	return exit
}

// exportBatch binds all tickets on a physical device to its original baseline.
func (o *options) exportBatch(cmd *cobra.Command, dir string, inv *inventory.Inventory, platforms map[string]bootstrap.Platform, results []ticketResult) error {
	for _, cluster := range inv.Clusters() {
		if err := cmd.Context().Err(); err != nil {
			return err
		}
		var plans []*design.Plan
		var intents []design.Intent
		var reports []*report.Firewall
		for _, ticket := range results {
			for i := range ticket.Report.Firewalls {
				r := &ticket.Report.Firewalls[i]
				if r.Cluster != cluster || r.Plan == nil {
					continue
				}
				plans = append(plans, r.Plan)
				reports = append(reports, r)
				for _, step := range r.Plan.Steps() {
					intents = append(intents, step.Intent)
				}
			}
		}
		combined := design.Merge(plans...)
		if combined == nil || len(combined.Changes) == 0 {
			continue
		}
		target := reviewTarget(inv, platforms, cluster)
		if err := design.VerifyPartsContext(cmd.Context(), target.Firewall, combined, intents, o.deps.Now()); err != nil {
			return err
		}
		path, err := o.exportPlan(cmd, dir, target, combined)
		if err != nil {
			return err
		}
		for _, r := range reports {
			r.Artifact = path
		}
	}
	return nil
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
	md := format == formatMarkdown
	if md {
		p.f("## 批量工单汇总（%d 单）\n\n| 工单 | 请求 | 结论 | 变更 |\n|---|---|---|---|\n", len(results))
	} else {
		p.f("批量工单汇总（%d 单）：\n", len(results))
	}
	for _, r := range results {
		t := r.Ticket
		request := t.Src + " → " + t.Dst + " " + t.Service
		verdict, change := "工单输入无效："+r.Error, "-"
		if r.Report != nil {
			verdict = r.Report.conclusion(r.DependsOn...) + flowSummary(r.Report.Flows)
			change = changeSummary(*r.Report)
		}
		if md {
			p.f("| %s | %s | %s | %s |\n", mdCell(t.ID), mdCell(request), mdCell(verdict), mdCell(change))
		} else {
			p.f("  %-16s %s\n      %s；%s\n", t.ID, request, verdict, change)
		}
	}
	if p.err != nil {
		return p.err
	}
	for _, r := range results {
		if r.Report == nil {
			continue
		}
		view := base
		view.fws = r.fws
		view.dependsOn = r.DependsOn
		if md {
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
	return nil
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
