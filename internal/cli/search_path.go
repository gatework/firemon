package cli

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
)

func printNotes(p *printer, notes []intake.Note) {
	for _, n := range notes {
		line := "  " + text(fieldText, n.Field, string(n.Field)) + " " + n.Input + "：" + text(noteText, n.Code, n.Code.String())
		if n.Result != "" && !n.Skipped() {
			line += " → " + n.Result
		}
		p.f("%s\n", line)
	}
}

func printPath(p *printer, path access.Path) {
	target := ""
	if path.Domain != "" {
		target += " 域名 " + path.Domain
	}
	if path.Application != "" {
		target += " 应用 " + path.Application
	}
	if path.VirtualRouter != "" {
		target += " 虚拟路由 " + path.VirtualRouter
		if path.EgressVirtualRouter != "" && path.EgressVirtualRouter != path.VirtualRouter {
			target += " → " + path.EgressVirtualRouter
		}
	}
	p.f("  路径 %s → %s%s：%s\n", zoneIface(path.From, path.Ingress), zoneIface(path.To, path.Egress), target, text(verdictText, path.Verdict, path.Verdict.String()))
	if path.BypassPolicyRoute != "" {
		p.f("    策略路由 %s 按路由表转发\n", path.BypassPolicyRoute)
	}
	if path.PolicyRoute != "" {
		p.f("    策略路由 %s 选择出口\n", path.PolicyRoute)
	}
	for _, c := range path.Conditions {
		p.f("    前提：%s\n", conditionText(c))
	}
	printApplicationPorts(p, path)
	for _, ref := range path.NATSkipped {
		p.f("    已跳过禁用的 NAT 规则 %s\n", ref.ID())
	}
	for _, n := range path.NAT {
		if n.Uncertain {
			p.f("    NAT %s 可能生效，无法判定\n", n.RuleID)
			continue
		}
		order := ""
		if n.RuleNumber > 0 {
			order = fmt.Sprintf("（第 %d 条，按顺序首条命中）", n.RuleNumber)
		}
		if n.Exempt {
			p.f("    NAT 豁免 %s%s：%s\n", n.RuleID, order, orDash(n.Traffic))
			continue
		}
		kind := text(natSideText, n.Side, n.Side.String())
		if n.Static {
			kind += "（静态映射）"
		}
		p.f("    %s %s%s：%s → %s\n", kind, n.RuleID, order, orDash(n.Traffic), n.Translated)
	}
}

// haNote identifies the peers whose synchronization the operator must verify.
func printApplicationPorts(p *printer, path access.Path) {
	if len(path.AppPorts) > 0 {
		var apps []string
		for _, a := range path.AppPorts {
			for _, n := range a.Applications {
				if !slices.Contains(apps, n) {
					apps = append(apps, n)
				}
			}
		}
		shown := apps[:min(len(apps), 8)]
		more := ""
		if len(apps) > len(shown) {
			more = " 等"
		}
		p.f("    %d 条 application-default 策略（%s%s）的已知默认端口排除了本次请求中的部分服务\n",
			len(path.AppPorts), strings.Join(shown, "、"), more)
	}

}

func haNote(devices []inventory.Device, on string) string {
	var others []string
	for _, d := range devices {
		if d.Name != on {
			others = append(others, d.Label())
		}
	}
	if len(others) == 0 {
		return ""
	}
	return "，变更后核对 HA 对端 " + strings.Join(others, "、") + " 的同步状态"
}

// conditionText renders a path condition.
func conditionText(c query.Condition) string {
	if c.Matches {
		return "策略路由 " + c.PolicyRoute + " 命中（含无法离线判定的条件，如用户组）"
	}
	return "策略路由 " + c.PolicyRoute + " 不命中"
}

func zoneIface(zone, iface string) string {
	if iface == "" {
		return orDash(zone)
	}
	return orDash(zone) + "(" + iface + ")"
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// natReview names the publication input or device evidence still needed.
func natReview(n *design.NATOutcome) string {
	if n == nil {
		return ""
	}
	switch n.Status {
	case design.NATStatusNeedsAddress:
		return cmp.Or(zhReason(n.Reason), "NAT 发布缺少公网地址") + "，请用 --nat-ip 指定"
	case design.NATStatusConflict:
		detail := cmp.Or(zhReason(n.Reason), "NAT 映射冲突")
		if len(n.Existing) > 0 {
			return "NAT 规则 " + strings.Join(n.Existing, "、") + "：" + detail + "，请核对 --nat-ip 或 --nat-port"
		}
		return detail + "，请核对双向转换的地址和首条命中规则"
	case design.NATStatusIndeterminate:
		return "请核对 NAT 规则及转发路径：" + zhReason(n.Reason)
	case design.NATStatusAdded, design.NATStatusSatisfied, design.NATStatusUnset:
	}
	return ""
}

// printNATOutcome writes the NAT part of a plan.
func printNATOutcome(p *printer, n *design.NATOutcome) {
	if n != nil {
		p.f("  NAT 设计：%s\n", natOutcomeText(n))
	}
}

func natOutcomeText(n *design.NATOutcome) string {
	if why := natReview(n); why != "" {
		return why
	}
	line := text(natStatusText, n.Status, n.Status.String())
	switch {
	case len(n.Existing) > 0:
		line += "，已由 NAT 规则 " + strings.Join(n.Existing, ",") + " 按顺序首条命中完成"
	case n.Rule != "":
		line += "，新增规则 " + n.Rule
		if n.Before != "" {
			line += "，放在规则 " + n.Before + " 之前（NAT 按顺序匹配，越靠前越优先）"
		} else {
			line += "，放在列表末尾"
		}
	}
	if n.Address != "" {
		line += "，地址 " + n.Address
	}
	if n.Interface != "" {
		line += "，使用 " + n.Interface + " 接口地址"
	}
	if n.Reused {
		line += "（复用已有 NAT 地址）"
	}
	if n.Reason != "" {
		line += "：" + zhReason(n.Reason)
	}
	return line
}
