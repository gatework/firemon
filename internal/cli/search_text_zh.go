package cli

import (
	"fmt"
	"strings"
	"time"

	"github.com/gatework/firemon/report"
)

const (
	reviewPublicationPath = "公网发布路径尚未确认，请核对 --nat-ip 与现有映射的转发路径"
	ticketLineLabel       = "第 %d 行"
	ticketAfterChanges    = "工单 %s 执行后：%s"
	ticketGrantedAfter    = "需先执行工单 %s，执行后此申请已放通"
	reviewDomain          = "未定位到域名流量经过的防火墙，请核对域名解析和目的区域（--resolve 或 --to-zone）"
	reviewBridge          = "透明转发路径缺少区域绑定，请核对设备清单中的网段或指定 --from-zone 和 --to-zone"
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
	if r.Disposition == "no_change" && r.Status == report.StatusFullMatch {
		return fmt.Sprintf(ticketGrantedAfter, strings.Join(after, "、"))
	}
	return fmt.Sprintf(ticketAfterChanges, strings.Join(after, "、"), verdict)
}

func (r searchReport) verdict() string {
	switch r.Disposition {
	case "review_required":
		return "需确认。" + r.ReviewReason
	case "no_change":
		if r.Settled() {
			return "无需策略。源和目的位于已确认的同一区域一侧"
		}
		return "无需变更。当前配置已放通申请流量"
	case "verified_change":
		if r.Status == report.StatusFullMatch {
			return "需要变更。核查时刻已放通，覆盖完整申请仍需实施已验证的方案"
		}
		return "需要变更。方案已通过配置模拟验证"
	default:
		return "需要变更。此次仅核查现状"
	}
}
