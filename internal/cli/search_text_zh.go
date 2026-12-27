package cli

import (
	"cmp"
	"fmt"
	"strings"
	"time"

	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/inventory"
)

const (
	missingActiveText     = "集群缺少已登记的主设备配置"
	reviewPublicationPath = "公网发布路径尚未确认，请核对 --nat-ip 与现有映射的转发路径"
	ticketAfterChanges    = "工单 %s 执行后：%s"
	ticketGrantedAfter    = "需先执行工单 %s，执行后此申请已放通"
	reviewDomain          = "未定位到域名流量经过的防火墙，请核对域名解析和目的区域（--resolve 或 --to-zone）"
	reviewBridge          = "当前请求无法确定透明转发的区域对，请核对端点地址与清单中的区域绑定"
	reviewCoverage        = "部分流量的防火墙归属待核实，请核对受保护网段和区域绑定"
	reviewPath            = "流量路径未定位，请核对源和目的的路由、区域绑定及清单覆盖范围"
	reviewZoneConflict    = "区域或虚拟路由证据不一致，请核对设备配置与清单绑定"
	reviewTruncated       = "评估已截断，请缩小查询范围后重试"
	reviewNoRoute         = "目的 %s 无路由，请核对路由和下一跳"
	reviewDeny            = "请核对阻止变更的拒绝策略 %s"
	reviewPlanCoverage    = "方案尚未覆盖全部流量：%s"
	reviewVerification    = "方案未通过验证：%s"
	reviewMissingPlan     = "缺少覆盖全部流量的已验证方案，请用 -v 核对处置依据"
	reviewPolicy          = "请用 -v 核对可能先命中的规则及其匹配条件"
)

func (r searchReport) conclusion(after ...string) string {
	verdict := r.verdict()
	if !r.EvaluatedAt.IsZero() {
		verdict += "（核查时刻 " + r.EvaluatedAt.Format(time.RFC3339) + "）"
	}
	if len(after) == 0 {
		return verdict
	}
	if r.Disposition == "no_change" && r.Status == access.StatusFullMatch {
		return fmt.Sprintf(ticketGrantedAfter, strings.Join(after, "、"))
	}
	return fmt.Sprintf(ticketAfterChanges, strings.Join(after, "、"), verdict)
}

func (r searchReport) verdict() string {
	switch r.Disposition {
	case access.ReviewRequired:
		return "需确认。" + r.ReviewReason
	case access.NoChange:
		if r.SameEndpoint() {
			return "无需策略。"
		}
		if r.NoFirewallTraversal() {
			return "无需策略。源和目的位于已确认的同一区域一侧"
		}
		return "无需变更。当前配置已放通申请流量"
	case access.VerifiedChange:
		if r.Status == access.StatusFullMatch {
			return "需要变更。核查时刻已放通，覆盖完整申请仍需实施已验证的方案"
		}
		return "需要变更。方案已通过配置模拟验证"
	case access.ChangeRequired:
		return "需要变更。此次仅核查现状"
	}
	return "需确认。处置依据不足"
}

// summary always describes the whole ticket, including when only one page is displayed.
func (v reportView) summary(r searchReport) string {
	if !v.access {
		return r.conclusion(v.dependsOn...) + r.flowSummary()
	}
	var decision string
	switch {
	case r.NeedsReview:
		decision = "需确认。当前配置依据不足"
		if v.detail || len(r.MissingConfigurations) > 0 {
			decision = "需确认。" + r.ReviewReason
		}
	case r.SameEndpoint():
		decision = "无需策略。"
	case r.NoFirewallTraversal():
		decision = "无需策略。源和目的位于已确认的同一区域一侧"
	case r.Status == access.StatusFullMatch:
		decision = "当前配置已放通申请流量"
	case len(r.Flows) == 1:
		decision = "当前策略判定为" + currentFlow(r.Flows[0])
	default:
		decision = "当前策略未全部放通申请流量"
	}
	if !r.EvaluatedAt.IsZero() {
		decision += "（核查时刻 " + r.EvaluatedAt.Format(time.RFC3339) + "）"
	}
	if len(v.dependsOn) != 0 {
		decision = fmt.Sprintf(ticketAfterChanges, strings.Join(v.dependsOn, "、"), decision)
	}
	if m := r.FlowMatrix; m != nil && (m.Page > 0 || m.Aggregated) {
		return decision + r.flowSummary()
	}
	if len(r.Flows) < 2 {
		return decision
	}
	counts := make(map[string]int)
	var order []string
	for _, flow := range r.Flows {
		outcome := currentFlow(flow)
		if counts[outcome] == 0 {
			order = append(order, outcome)
		}
		counts[outcome]++
	}
	var parts []string
	for _, outcome := range order {
		parts = append(parts, itoa(counts[outcome])+" 条"+outcome)
	}
	return decision + "（" + strings.Join(parts, "，") + "）"
}

// issueText translates access proof gaps for the operator.
func coverageGapText(gap inventory.CoverageGap) string {
	return issueText(access.ReviewIssue{Code: access.IncompleteEvidence, Detail: cmp.Or(gap.Detail, gap.Reason), Member: gap.Member, ClusterID: gap.ClusterID})
}

func issueText(issue access.ReviewIssue) string {
	labels := map[access.IssueCode]string{
		access.UnlocatedDomain: reviewDomain, access.UnknownOwnership: reviewCoverage,
		access.AmbiguousOwnership: "多台设备的路由推导出相同的网段归属，请核对流量实际经过的设备",
		access.UnlocatedPath:      reviewPath, access.ZoneConflictEvidence: reviewZoneConflict,
		access.Truncated: reviewTruncated, access.UncertainNAT: "NAT 转换路径待核实",
		access.PublicationPath: reviewPublicationPath, access.UncertainPolicy: reviewPolicy,
		access.MissingPlan: reviewMissingPlan, access.ScopeLimit: "范围核验达到上限，请缩小查询范围",
		access.AddressFamily:      "源和目的地址版本不同",
		access.MergedPlanCoverage: "合并方案未通过该设备的范围核验",
		access.SharedArrival:      "设备上的策略匹配范围与待确认流量重叠",
	}
	message := labels[issue.Code]
	// Only findings with structured details require formatting here.
	switch issue.Code {
	case access.UnlocatedDomain, access.UnknownOwnership, access.AmbiguousOwnership, access.UnlocatedPath, access.ZoneConflictEvidence,
		access.Truncated, access.UncertainNAT, access.PublicationPath, access.UncertainPolicy, access.MissingPlan, access.ScopeLimit,
		access.AddressFamily, access.MergedPlanCoverage, access.SharedArrival:
		// These findings have a complete message in labels.
	case access.BridgeZones:
		message = strings.ReplaceAll(issue.Detail, ", ", "、") + "：" + reviewBridge
	case access.Forwarding:
		message = "转发路径待核实：" + issue.Detail
	case access.UnselectedRouter:
		message = "非默认虚拟路由 " + issue.Detail + " 有网段归属依据，请补充清单绑定或用 --virtual-router 指定已确认的虚拟路由"
	case access.PolicyDiscard:
		message = "请核对策略路由 " + issue.Detail + " 的丢弃动作和命中条件，单独修改安全策略无法恢复转发"
	case access.Unrouted:
		message = fmt.Sprintf(reviewNoRoute, cut(issue.Detail, false))
	case access.DenyConflict:
		message = fmt.Sprintf(reviewDeny, issue.Detail)
	case access.UnknownPlanCoverage:
		message = fmt.Sprintf(reviewPlanCoverage, cut(planNote(issue.Detail), false))
	case access.VerificationFailed:
		message = fmt.Sprintf(reviewVerification, cut(zhReason(issue.Detail), false))
	case access.NATDesign:
		message = natReview(issue.NAT)
	case access.UnsupportedVirtualSystem:
		message = "虚拟系统 " + issue.Detail + " 的变更缺少经过验证的下发范围"
	case access.IncompleteEvidence:
		switch issue.Detail {
		case inventory.MissingActiveMember:
			message = missingActiveText
		case inventory.UnconfirmedHARole:
			message = "同次采集未确认唯一活动成员，请核对主备配置与角色观测"
		case "historical_context_unavailable":
			message = "归档缺少核查所需的历史拓扑和解析上下文"
		case "historical_model_version_unavailable":
			message = "已用当前模型重新解析归档原文，历史模型的判定仍需复核"
		case "observation_source_unavailable":
			message = "归档缺少配置来源，请重新采集或导入带来源的备份"
		case "identity_unavailable":
			message = "未确认采集设备身份，请核对目标设备并重新采集"
		case "expected_roster_unavailable":
			message = "归档缺少应核查的设备清单"
		default:
			message = "配置证据不完整：" + issue.Detail
		}
	case access.MissingConfigurations:
		message = "缺少设备配置：" + strings.ReplaceAll(issue.Detail, ", ", "、") + "。以下仅显示已有配置的核查结果。"
	}
	if issue.Member != "" {
		return issue.Member + "：" + message
	}
	if issue.ClusterID != "" {
		return issue.ClusterID + "：" + message
	}
	return message
}
