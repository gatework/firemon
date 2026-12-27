package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/gatework/netops/v2/store"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/store/disk"

	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/internal/workflow"
	cloud "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

func (o *options) cloudPlan(cmd *cobra.Command) error {
	if err := cloudFlags(cmd, "strict", "plan-file", "script", "rollback-of", "journal", "verbose", "require-explicit", "override-deny", "src", "dst", "service", "description", "name"); err != nil {
		return err
	}
	ctx := cmd.Context()
	path, edit, undo := stringFlag(cmd, "plan-file"), stringFlag(cmd, "script"), stringFlag(cmd, "rollback-of")
	if (path != "" || undo != "") && cloudScopeFlags(cmd) {
		return &usageError{errors.New("原方案已固定申请范围，不能另传流量或描述参数")}
	}
	root := o.changeJournal(cmd)
	var order workflow.CloudOrder
	var err error
	switch {
	case undo != "":
		if path != "" || edit != "" || o.cloudInput() {
			return &usageError{errors.New("--rollback-of 仅接受已执行的云方案摘要")}
		}
		if err := o.bindJournal(cmd); err != nil {
			return err
		}
		order, err = workflow.PlanCloudRollback(ctx, root, undo)
	case path != "":
		if o.cloudInput() {
			return &usageError{errors.New("审批文件已固定策略表和基线")}
		}
		order, err = o.importCloud(cmd, path)
		if err == nil && cmd.Flags().Changed("script") {
			var body []byte
			body, _, err = disk.ReadFile(ctx, edit, 16<<20)
			if err == nil && len(strings.TrimSpace(string(body))) == 0 {
				err = errors.New("云变更脚本为空")
			}
			if err == nil {
				order, err = workflow.ReviewCloud(ctx, root, order.Digest, string(body))
			}
		}
	case o.cloudInput() && edit == "":
		return o.issueCloudPlan(cmd)
	default:
		return &usageError{errors.New("请用 --plan-file 指定原 .cloudplan 审批文件")}
	}
	if err != nil {
		return err
	}
	if err := o.indexChange(cmd, "", o.changeJournal(cmd), order.Digest, "", ""); err != nil {
		return err
	}
	return o.printCloudOrder(cmd, order)
}

func (o *options) importCloud(cmd *cobra.Command, path string) (workflow.CloudOrder, error) {
	var order workflow.CloudOrder
	if err := readCloudJSON(cmd.Context(), path, &order); err != nil {
		return order, &usageError{err}
	}
	return o.saveImportedCloud(cmd, order)
}

func (o *options) saveImportedCloud(cmd *cobra.Command, order workflow.CloudOrder) (workflow.CloudOrder, error) {
	if err := o.bindJournal(cmd); err != nil {
		return order, err
	}
	order, err := workflow.ImportCloud(cmd.Context(), o.changeJournal(cmd), order)
	if err == nil {
		err = o.indexChange(cmd, "", o.changeJournal(cmd), order.Digest, "", "")
	}
	return order, err
}

func (o *options) showCloud(cmd *cobra.Command, ref string) (bool, error) {
	root := o.changeJournal(cmd)
	if isAttemptID(ref) {
		r, found, err := workflow.ShowCloudAttempt(cmd.Context(), root, ref)
		if err != nil || !found {
			return found, err
		}
		return true, o.printCloudResult(cmd, r)
	}
	var order workflow.CloudOrder
	var err error
	if strings.HasSuffix(ref, ".cloudplan") {
		order, err = o.readCloudOrder(cmd, ref)
	} else {
		exists, err := workflow.CloudOrderExists(cmd.Context(), root, ref)
		if !exists || err != nil {
			return false, err
		}
		order, err = workflow.ReviewCloud(cmd.Context(), root, ref, "")
		if err != nil {
			return true, err
		}
	}
	if err != nil {
		return true, err
	}
	return true, o.printCloudOrder(cmd, order)
}

func (o *options) printCloudOrder(cmd *cobra.Command, order workflow.CloudOrder) error {
	if o.json {
		return writeJSON(cmd, struct {
			workflow.CloudOrder
			EvaluationMode string `json:"evaluation_mode"`
		}{order, "strict"})
	}
	p := &printer{w: cmd.OutOrStdout()}
	p.f("目标策略表　%s　%s\n审批摘要　%s\n", order.Baseline.Target.ID, order.Baseline.Target.Region, order.Digest)
	if order.Original != "" {
		p.f("回退原方案　%s\n", order.Original)
	}
	o.cloudBlock(p, "执行脚本", order.Forward)
	o.cloudBlock(p, "回退脚本", order.Rollback)
	return p.err
}

func (o *options) cloudExecutionPlan(cmd *cobra.Command, ref string, verify bool) (workflow.CloudOrder, bool, error) {
	ctx, root := cmd.Context(), o.changeJournal(cmd)
	digest := ref
	var found bool
	var err error
	path := stringFlag(cmd, "plan-file")
	if verify {
		source, ok, err := workflow.CloudVerificationSource(ctx, root, ref)
		if errors.Is(err, workflow.ErrCloudVerificationSource) {
			return workflow.CloudOrder{}, true, &usageError{err}
		}
		if !ok || err != nil {
			return workflow.CloudOrder{}, ok, err
		}
		digest, found = source.Digest, true
	} else {
		found, err = workflow.CloudOrderExists(ctx, root, ref)
		if err != nil || (!found && !strings.HasSuffix(path, ".cloudplan")) {
			return workflow.CloudOrder{}, found, err
		}
	}
	if err := cloudFlags(cmd, "confirm", "journal", "plan-file"); err != nil {
		return workflow.CloudOrder{}, true, err
	}
	if path != "" {
		approved, err := o.readCloudOrder(cmd, path)
		if err != nil {
			return workflow.CloudOrder{}, true, err
		}
		if approved.Digest != ref {
			return workflow.CloudOrder{}, true, &usageError{errors.New("云审批文件与指定摘要不同")}
		}
		if !found {
			order, err := o.saveImportedCloud(cmd, approved)
			return order, true, err
		}
	}
	order, err := workflow.ReviewCloud(ctx, root, digest, "")
	return order, true, err
}

func (o *options) runCloudChange(cmd *cobra.Command, ref string, verify bool) (bool, error) {
	order, ok, err := o.cloudExecutionPlan(cmd, ref, verify)
	if err != nil || !ok {
		return ok, err
	}
	if err := o.checkOperatorTarget(cmd.Context(), order.Baseline.Target); err != nil {
		return true, err
	}
	if cmd.Flags().Changed("confirm-scope") {
		return true, &usageError{errors.New("云方案不接受 --confirm-scope")}
	}
	action, confirm := "apply", stringFlag(cmd, "confirm")
	if verify {
		action = "verify"
	} else if order.Original != "" {
		action = "rollback"
	}
	if !verify {
		if err := o.bindJournal(cmd); err != nil {
			return true, err
		}
	}
	r, runErr := workflow.RunJournalCloud(cmd.Context(), o.journals, ref, action, confirm, func() (workflow.CloudAPI, error) {
		return o.openCloud(order.Baseline.Target.Region)
	})
	if runErr != nil && r.ID == "" {
		return true, runErr
	}
	if runErr == nil && r.ControlPlane == "confirmed" && r.Snapshot != "" {
		if err := o.cacheCloudReadback(cmd, r, order.Baseline.Target); err != nil {
			runErr = fmt.Errorf("云端已回读，本地解析失败：%w", err)
		}
	}
	if r.ID != "" {
		runErr = errors.Join(runErr, o.indexChange(cmd, "", o.changeJournal(cmd), r.Digest, r.ID, r.Status))
	}
	if err := o.printCloudResult(cmd, r); err != nil {
		return true, errors.Join(runErr, err)
	}
	if runErr != nil {
		return true, runErr
	}
	if r.ControlPlane != "confirmed" || verify && r.DataPlane != "confirmed" {
		return true, errUndecided
	}
	return true, nil
}

func (o *options) printCloudResult(cmd *cobra.Command, r workflow.CloudResult) error {
	if o.json {
		return writeJSON(cmd, r)
	}
	status := map[string]string{"confirmed": "已确认", "pending": "待核实", "partial": "部分执行", "rolled_back": "已回退", "rolling_back": "回退中", "not_sent": "未发送", "incomplete": "未完成"}
	p := &printer{w: cmd.OutOrStdout()}
	if r.ID != "" {
		p.f("执行 ID　%s\n", r.ID)
	}
	if r.Source != "" {
		p.f("原下发记录　%s\n", r.Source)
	}
	p.f("方案 %s　执行 %s\n控制面配置回读　%s\n数据面流量证据　%s\n", r.Digest, cmp.Or(status[r.Status], r.Status), cmp.Or(status[r.ControlPlane], r.ControlPlane), cmp.Or(status[r.DataPlane], r.DataPlane))
	if r.Failure != "" {
		p.f("失败原因　%s\n", r.Failure)
	}
	return p.err
}

func (o *options) verifyCloudOrder(cmd *cobra.Command, path string) error {
	if err := cloudFlags(cmd, "journal"); err != nil {
		return err
	}
	order, err := o.readCloudOrder(cmd, path)
	if err != nil {
		return err
	}
	r, err := workflow.CloudHistory(cmd.Context(), o.changeJournal(cmd), order.Digest, "verify")
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if err := o.printCloudResult(cmd, workflow.CloudResult{Digest: order.Digest, Status: "pending", ControlPlane: "pending", DataPlane: "pending"}); err != nil {
			return err
		}
		return errUndecided
	}
	if err = o.printCloudResult(cmd, r); err != nil {
		return err
	}
	if r.ControlPlane != "confirmed" || r.DataPlane != "confirmed" {
		return errUndecided
	}
	return nil
}

func (o *options) readCloudOrder(cmd *cobra.Command, path string) (workflow.CloudOrder, error) {
	var p workflow.CloudOrder
	if err := readCloudJSON(cmd.Context(), path, &p); err != nil {
		return p, &usageError{err}
	}
	return workflow.VerifyCloudOrder(cmd.Context(), o.changeJournal(cmd), p)
}

func cloudScopeFlags(cmd *cobra.Command) bool {
	for _, f := range []string{"src", "dst", "service", "description", "name", "require-explicit", "override-deny"} {
		if cmd.Flags().Changed(f) {
			return true
		}
	}
	return false
}

func (o *options) issueCloudPlan(cmd *cobra.Command) error {
	src, dst, svc := stringFlag(cmd, "src"), stringFlag(cmd, "dst"), stringFlag(cmd, "service")
	in, err := intake.Parse(src, dst, svc, intake.Options{})
	if err != nil {
		return &usageError{err}
	}
	if len(in.Applications)+len(in.DstDomains) > 0 {
		return &usageError{errors.New("云策略设计需要 IP 地址和协议端口")}
	}
	explicit, _ := cmd.Flags().GetBool("require-explicit")
	override, _ := cmd.Flags().GetBool("override-deny")
	i := cloud.Intent{Source: in.Src.String(), Destination: in.Dst.String(), Service: in.Service.String(), Action: "accept", OverrideDeny: override, RequireExplicit: explicit, Description: cmp.Or(stringFlag(cmd, "description"), stringFlag(cmd, "name"))}
	s, err := o.cloudRead(cmd)
	if err != nil {
		return err
	}
	report, err := o.cloudAssess(cmd.Context(), s, i, 0)
	if err != nil {
		return err
	}
	if report.Decision.Verdict == "indeterminate" {
		if err := o.printCloudAccess(cmd, report); err != nil {
			return err
		}
		return errUndecided
	}
	script, err := cloud.DesignContext(cmd.Context(), s, i)
	if cmd.Context().Err() != nil {
		return cmd.Context().Err()
	}
	if err != nil {
		return o.cloudPending(cmd, err.Error())
	}
	if len(script.Operations) == 0 {
		return o.printCloudAccess(cmd, report)
	}
	if err := o.bindJournal(cmd); err != nil {
		return err
	}
	order, err := workflow.SealCloud(cmd.Context(), o.changeJournal(cmd), s, i, script)
	if err != nil {
		return err
	}
	if err := o.indexChange(cmd, "", o.changeJournal(cmd), order.Digest, "", ""); err != nil {
		return err
	}
	return o.printCloudOrder(cmd, order)
}

func (o *options) cacheCloudReadback(cmd *cobra.Command, r workflow.CloudResult, target cloud.Target) error {
	var actual cloud.Snapshot
	if err := readCloudJSON(cmd.Context(), r.Snapshot, &actual); err != nil {
		return err
	}
	if actual.Target != target || !actual.Complete {
		return errors.New("回读观测的目标或完整性与审批不符")
	}
	_, err := o.cloudConfig(cmd.Context(), actual)
	return err
}

func (o *options) checkOperatorTarget(ctx context.Context, want cloud.Target) error {
	if o.deps.operatorEnvironment == "" {
		return nil
	}
	o.cloudTarget = want.ID
	target, err := o.lookupCloudTarget(ctx)
	if err != nil || target != want {
		return &usageError{errors.New("云端回读要求方案绑定服务拓扑中登记的策略表")}
	}
	return nil
}
