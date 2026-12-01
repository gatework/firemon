package cli

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/report"
)

const (
	reviewPublicationPath = "公网发布路径尚未确认，请核对 --nat-ip 与现有映射的转发路径"
	ticketLineLabel       = "第 %d 行"
	ticketAfterChanges    = "工单 %s 执行后：%s"
	ticketGrantedAfter    = "需先执行工单 %s，执行后此申请已放通"
	reviewDomain          = "未定位到域名流量经过的防火墙，请核对域名解析和目的区域（--resolve 或 --to-zone）"
	reviewBridge          = "缺少透明防火墙的区域绑定，请核对库存网段或指定 --from-zone 和 --to-zone"
	reviewCoverage        = "部分流量未被库存覆盖，请核对受保护网段和区域绑定"
	reviewPath            = "流量路径未定位，请核对源和目的的路由、区域绑定及库存覆盖"
	reviewZoneConflict    = "库存区域绑定与路由冲突，请核对绑定和虚拟路由的实际出口"
	reviewTruncated       = "评估已截断，请缩小查询范围后重试"
	reviewNoRoute         = "目的 %s 无路由，请核对路由和下一跳"
	reviewDeny            = "请核对阻止变更的拒绝策略 %s"
	reviewPlanCoverage    = "方案尚未覆盖全部流量：%s"
	reviewVerification    = "方案未通过验证：%s"
	reviewMissingPlan     = "缺少覆盖全部流量的已验证方案，请用 -v 核对处置依据"
	reviewPolicy          = "请用 -v 核对可能先命中的规则及其匹配条件"
)

func (r searchReport) conclusion(detail bool, after ...string) string {
	verdict := r.verdict(detail)
	if len(after) > 0 {
		if !r.NeedsReview && r.Status == report.StatusFullMatch {
			return fmt.Sprintf(ticketGrantedAfter, strings.Join(after, "、"))
		}
		return fmt.Sprintf(ticketAfterChanges, strings.Join(after, "、"), verdict)
	}
	return verdict
}

func (r searchReport) verdict(detail bool) string {
	if r.NeedsReview {
		if r.Status == report.StatusPartialMatch {
			return "需确认 —— 部分流量已放通。" + r.reason
		}
		return "需确认 —— " + r.reason
	}
	if r.Settled() {
		return "无需策略 —— 已确认两端位于防火墙同一侧"
	}
	if r.Status == report.StatusFullMatch {
		if detail {
			return "完全命中"
		}
		return "无需变更 —— 已有策略放通"
	}
	if !detail {
		var changes []string
		for _, d := range r.Devices {
			if n := len(d.Added) + len(d.Modified); n > 0 {
				changes = append(changes, d.Device.Label()+" "+itoa(n)+" 条")
			}
		}
		if len(changes) > 0 {
			return "需要变更 —— " + strings.Join(changes, "，") + "（脚本见下）"
		}
	}
	word := plannedWord(r.Report)
	if r.Status == report.StatusIndeterminate || slices.ContainsFunc(r.Firewalls, undecided) {
		return cmp.Or(word, "需要变更") + "（无法离线判定的部分，由已验证的方案确保放通）"
	}
	if word != "" {
		return word
	}
	if slices.ContainsFunc(r.Firewalls, func(f report.Firewall) bool {
		return f.Plan != nil && f.Plan.NAT != nil && f.Plan.NAT.Status == design.NATStatusAdded
	}) {
		return "需要新增 NAT 规则"
	}
	if r.Status == report.StatusPartialMatch {
		return "部分命中，未放通的流量需要变更"
	}
	return text(statusText, r.Status, r.Status.String())
}
