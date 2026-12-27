package cli

import (
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/change"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/term"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/planfile"
)

func (o *options) printPlan(cmd *cobra.Command, d *planfile.Document, b planfile.Binding, verbosity int) error {
	if o.json {
		return o.writeReadResult(cmd, struct {
			planfile.Binding
			EvaluationMode string            `json:"evaluation_mode"`
			Digest         evidence.Digest   `json:"digest"`
			Vendor         firemon.Vendor    `json:"vendor"`
			Baseline       evidence.Digest   `json:"baseline"`
			Expected       evidence.Digest   `json:"expected"`
			RequireActive  bool              `json:"require_active"`
			Verified       bool              `json:"verified"`
			ModelVersion   int               `json:"model_version"`
			Bypassed       []string          `json:"bypassed_denies,omitempty"`
			ScopeDigest    evidence.Digest   `json:"scope_digest,omitempty"`
			Segment        *planfile.Segment `json:"segment,omitempty"`
			Script         change.Script     `json:"script"`
		}{b, "strict", d.Digest(), d.Vendor(), d.Baseline(), d.Expected(), d.RequireActive(), d.CheckModel() == nil, d.ModelVersion(), d.BypassedDenies(), d.ScopeDigest(), d.Segment(), d.Script()})
	}
	return previewReview(cmd, false, verbosity, d)
}

func (o *options) printAttempt(cmd *cobra.Command, r deploy.Attempt, doc *planfile.Document) error {
	if o.json {
		script := doc.Script()
		if r.Previous && r.ReviewDigest != doc.Digest() {
			script = change.Script{Commands: change.Commands(r.Record.Commands...)}
		}
		return writeJSON(cmd, struct {
			deploy.Attempt
			Script change.Script `json:"script"`
		}{r, script})
	}
	out := &printer{w: cmd.OutOrStdout()}
	out.f("执行 %s  方案 %s\n", r.ID, r.Plan)
	if r.Source != "" {
		out.f("原下发 %s\n", r.Source)
	}
	if r.Previous {
		out.f("显示先前的执行回执，本次未发送命令\n")
	}
	if t := r.Record.Identity.Device; t.Mgmt.IsValid() {
		out.f("目标设备 %s\n", term.SingleLine(t.Label()))
	}

	if r.Record.Status == "" && r.Writes == "" {
		out.f("未取得设备执行回执\n")
	} else {
		out.f("设备写入 %s，配置回读 %s，设备保存或提交 %s，缓存 %s\n", deploymentPhase(r.Writes), deploymentPhase(r.Readback), deploymentPhase(r.Persistence), deploymentPhase(r.Snapshot))
	}
	if r.CandidateBatch && (r.CandidateIssue != "" || r.Persistence != deploy.Confirmed) {
		out.f("%s\n", candidateProgress(r.Receipt))
	}
	if r.Environment != "" {
		out.f("环境 %s  归档 %s\n", term.SingleLine(r.Environment), deploymentPhase(r.Archive))
	}
	if r.ObjectIndex != "" {
		out.f("对象索引 %s\n", deploymentPhase(r.ObjectIndex))
	}
	if r.Observation != "" {
		out.f("核验 %s  配置指纹 %s\n", r.Observation, r.Record.Observed)
	}
	if r.WindowExpired {
		out.f("已确认历史配置和保存结果，审批窗口已失效，不能据此判定当前放通。\n")
	}
	if r.Readback == deploy.Confirmed && !r.ObservedAt.IsZero() && r.Record.Observed.Valid() {
		if r.Observation == "" {
			out.f("配置指纹 %s\n", r.Record.Observed)
		}
		out.f("运行配置回读于 %s\n", r.ObservedAt.Format(time.RFC3339Nano))
	}
	if r.Failure != "" {
		out.f("失败原因 %s\n", r.Failure)
	}
	// A copyable command takes the user's root, never its internal v1 path.
	printAttemptRecovery(out, stringFlag(cmd, "journal"), r)
	return out.err
}

// Recovery follows the physical write. A publication failure after confirmed
// persistence needs a fresh observation, while a partial write needs review.
func printAttemptRecovery(out *printer, root string, r deploy.Attempt) {
	if r.Operation != "apply" || r.Status != "incomplete" || !r.MayHaveWritten() {
		return
	}
	if r.Writes != deploy.Confirmed || r.Readback != deploy.Confirmed || r.Persistence != deploy.Confirmed {
		rec := r.Record
		if !r.CandidateBatch && !r.NativeCommit && len(rec.Commands) > 0 {
			out.f("已记录完成 %d/%d 条命令\n", rec.Acked, len(rec.Commands))
			if i := rec.Pending; i != nil && *i >= 0 && *i < len(rec.Commands) {
				out.f("待核对第 %d 条命令：%s\n", *i+1, term.SingleLine(rec.Commands[*i]))
			}
		}
		out.f("请核对设备当前配置，再决定回退范围。\n")
	}
	// Replaying an approval may return a receipt from an earlier invocation.
	original := r.Origin
	if original == "" && !r.Previous {
		original = r.ID
	}
	if isAttemptID(original) && root == term.SingleLine(root) {
		out.f("按原下发记录回读复核：firemon change --verify %s", original)
		if root != "" {
			out.f(" --journal %s", quoteArgument(root))
		}
		out.f("\n")
	}
}

func candidateProgress(r deploy.Receipt) string {
	switch r.CandidateIssue {
	case "candidate_move_unsupported":
		return "驱动不支持 move 命令，整批未发送。请保留审阅顺序，转人工执行。"
	case "candidate_scope_unconfirmed":
		return "无法确认候选配置的管理员、软件版本或单系统范围，整批未发送。"
	case "candidate_lock_not_owned":
		return "无法确认配置锁和提交锁均归本次执行所有，已停止下发。"
	case "candidate_dirty":
		return "候选配置已有未提交变更，整批未发送。请先与设备管理员核实。"
	case "candidate_isolation_release_failed":
		return "设备锁释放结果待核实，请核对两把锁的归属及提交状态。"
	}
	switch {
	case r.Persistence == deploy.Confirmed:
		return "设备已确认候选配置提交，请核对运行配置的回读结果。"
	case r.Record.Failure == failure.CodeRejected:
		return "设备拒绝了候选配置批次，请核对拒绝原因、候选配置和当前运行配置。"
	case r.Writes == deploy.Skipped:
		return "候选配置预检未通过，整批未发送。"
	default:
		return "候选配置提交结果待核实，请核对候选配置与运行配置。若已生成提交作业，请核对作业的最终状态。"
	}
}

func deploymentPhase(p deploy.Phase) string { return text(deploymentPhaseText, p, string(p)) }
