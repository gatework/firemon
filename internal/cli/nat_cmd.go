package cli

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func newNATCmd(o *options) *cobra.Command {
	var ip, service, src, dst, vr string
	var verbose bool
	cmd := &cobra.Command{
		Use:   "nat --ip 地址 [--service 服务] [--virtual-router 路由器]",
		Short: "追查内外地址的源 NAT、目的 NAT 和静态映射",
		Long: "从内部地址查出访转换或发布地址，从公网地址查后端服务器或源地址池。公网地址配转换前服务，内部服务器配转换后服务。按虚拟路由器逐表核查，并结合清单中的受保护网段与安全区域判定映射。\n\n" +
			"用 --src、--dst 限定转换前的连接，配合 --service 核查端口和遮蔽范围。实际访问是否放通由 search 核查。-v 展开规则配置原文和复核依据。阿里云 NAT 边界通过 VPC 网关的 SNAT、DNAT 表核查地址及端口。",
		Example: "  firemon nat --device-config edge.conf --ip 172.16.0.10\n  firemon nat --environment lab --offline --topology fleet.yml --ip 198.51.100.80 --service tcp/80",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 0 {
				return &usageError{errors.New("不接受位置参数：请用 --ip 地址")}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if ip == "" {
				return &usageError{errors.New("需要 --ip 指定要查的地址")}
			}
			addr, err := traffic.ParseAddressSet(ip)
			if err != nil {
				return &usageError{errors.New("--ip 无法识别：请写 IP、网段或范围")}
			}
			var svc traffic.ServiceSet
			if service != "" {
				if svc, err = traffic.ParseServiceSet(service); err != nil {
					return &usageError{errors.New("--service 无法识别：请写 tcp/443、udp/53 这样的协议/端口")}
				}
			}
			scope := query.Request{VirtualRouter: vr, Service: svc}
			if src != "" {
				if scope.Src, err = traffic.ParseAddressSet(src); err != nil {
					return &usageError{errors.New("--src 无法识别：请指定转换前的源 IP、网段或范围")}
				}
			}
			if dst != "" {
				if scope.Dst, err = traffic.ParseAddressSet(dst); err != nil {
					return &usageError{errors.New("--dst 无法识别：请指定转换前的目的 IP、网段或范围")}
				}
			}
			if o.cloudInput() {
				return o.cloudNAT(cmd, addr)
			}
			return o.natLookup(cmd, addr, scope, verbose)
		},
	}
	cmd.Flags().StringVar(&ip, "ip", "", "要查的地址：内部地址或公网地址，IP、网段或范围")
	cmd.Flags().StringVar(&service, "service", "", "查询地址一侧的服务，例如 tcp/443（默认全部）")
	cmd.Flags().StringVar(&vr, "virtual-router", "", "仅核查指定虚拟路由器（默认逐个核查）")
	cmd.Flags().StringVar(&src, "src", "", "限定转换前的源地址，例如访问已发布服务的客户端")
	cmd.Flags().StringVar(&dst, "dst", "", "限定转换前的目的地址，例如出访源 NAT 的远端服务器")
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "显示本次匹配范围、配置依据与 NAT 规则原文")
	return cmd
}

// natFirewall is the JSON form of one firewall's NAT entries.
type natFirewall struct {
	Firewall  string           `json:"firewall"`
	Evaluated inventory.Device `json:"evaluated_member"`
	Entries   []query.NATUse   `json:"entries"`
	Routers   []string         `json:"virtual_routers_checked"`
}

func (o *options) natLookup(cmd *cobra.Command, addr traffic.AddressSet, scope query.Request, verbose bool) error {
	inv, _, fws, err := o.checkFleet(cmd)
	if err != nil {
		return err
	}
	out := make([]natFirewall, 0, len(fws))
	var entries, targets int
	for _, name := range slices.Sorted(maps.Keys(fws)) {
		routers := query.NATLookupRouters(fws[name])
		if scope.VirtualRouter != "" {
			if !slices.Contains(routers, scope.VirtualRouter) {
				continue
			}
			routers = []string{scope.VirtualRouter}
		}
		uses := []query.NATUse{}
		for _, vr := range routers {
			req := scope
			req.VirtualRouter = vr
			uses = append(uses, inv.NATLookup(name, addr, req)...)
		}
		if len(uses) > 0 {
			entries += len(uses)
			targets++
		}
		out = append(out, natFirewall{Firewall: name, Evaluated: inv.Devices(name)[0], Entries: uses, Routers: routers})
	}
	if scope.VirtualRouter != "" && len(out) == 0 {
		return &usageError{fmt.Errorf("所选防火墙均未配置虚拟路由器 %q", scope.VirtualRouter)}
	}
	if o.json {
		return o.writeReadResult(cmd, out)
	}
	p := &printer{w: cmd.OutOrStdout()}
	subject := addr.String()
	if !scope.Service.IsEmpty() {
		subject += " " + serviceText(scope.Service)
	}
	if !scope.Src.IsEmpty() {
		subject += "，转换前源 " + scope.Src.String()
	}
	if !scope.Dst.IsEmpty() {
		subject += "，转换前目的 " + scope.Dst.String()
	}
	if entries == 0 {
		scope := itoa(len(out)) + " 个防火墙或 HA 集群"
		if len(out) == 1 {
			scope = out[0].Evaluated.Label()
		}
		p.f("结论：已核查 %s，在可解析的映射中未找到与 %s 匹配的 NAT 规则或静态映射\n", scope, subject)
	} else {
		p.f("结论：%s 涉及 %d 个防火墙或 HA 集群的 %d 项 NAT 映射记录\n", subject, targets, entries)
	}
	for _, f := range out {
		o.printNATFirewall(cmd, p, f, verbose)
	}
	return p.err
}

func (o *options) printNATFirewall(cmd *cobra.Command, p *printer, f natFirewall, verbose bool) {
	p.f("\n■ %s", f.Firewall)
	if member := f.Evaluated.Label(); member != f.Firewall {
		p.f("（评估成员 %s）", member)
	}
	p.f("  已核查虚拟路由器 %s\n", strings.Join(f.Routers, "、"))
	if verbose {
		p.f("  配置依据：%s\n", configurationEvidence(f.Evaluated.Evidence))
	}
	for _, u := range f.Entries {
		p.f("  %s\n", natUseText(u))
		if verbose {
			p.f("    转换前复核范围：源 %s → 目的 %s，服务 %s\n", anyText(u.Query.Src), anyText(u.Query.Dst), serviceText(u.Query.Service))
			for _, issue := range u.Review {
				p.f("    需确认：%s\n", natReviewText(issue))
			}
			if len(u.SourceLines) > 0 {
				p.f("    规则原文\n")
				for _, line := range u.SourceLines {
					p.f("      %s\n", line)
				}
			} else {
				p.f("    当前配置未记录规则原文\n")
			}
		}
		if next := o.natAccessCommand(cmd, f.Evaluated, u); next != "" {
			p.f("    访问复核：%s\n", next)
		}
	}
}

// natAccessCommand reopens the reviewed source. Within the fleet the NAT
// table's local router can differ from the original client's ingress router.
func (o *options) natAccessCommand(cmd *cobra.Command, member inventory.Device, u query.NATUse) string {
	_, client := u.Query.Src.Single()
	_, server := u.Query.Dst.Single()
	if !client || !server || u.Query.Service.IsAny() || u.Query.Service.IsEmpty() {
		return ""
	}
	args := o.reviewSourceArgs([]string{"firemon", "search"}, false, "", member)
	if o.profile == nil && o.device.host != "" && o.file == "" && o.fixedSet == nil {
		for _, flag := range []string{"ssh-user", "port", "known-hosts", "command-timeout", "env-file"} {
			if f := cmd.Flags().Lookup(flag); f != nil && f.Changed {
				args = append(args, "--"+flag, quoteArgument(f.Value.String()))
			}
		}
	}
	if o.single() && u.VirtualRouter != "" {
		args = append(args, "--virtual-router", quoteArgument(u.VirtualRouter))
	}
	args = append(args, "--no-design", "--src", u.Query.Src.String(), "--dst", u.Query.Dst.String(), "--service", quoteArgument(u.Query.Service.String()))
	return strings.Join(args, " ")
}

// natUseText writes one NAT entry from the address's point of view.
func natUseText(u query.NATUse) string {
	label := "NAT 规则 " + u.ID
	if u.Static != nil {
		label = "静态 NAT " + u.ID
	}
	if u.Position > 0 {
		label += "（第 " + itoa(u.Position) + " 条）"
	}
	svc := func(s traffic.ServiceSet) string {
		if s.IsAny() || s.IsEmpty() {
			return ""
		}
		return " " + serviceText(s)
	}
	to := u.Translated.String()
	if u.Translated.IsEmpty() {
		to = "未解析地址"
		if u.Mode == firemon.TranslationModeInterface {
			to = "出接口地址"
			if u.Interface != "" {
				to = u.Interface + " 的接口地址"
			}
		}
	}
	// The internal service, when the rule translates the port.
	internal := ""
	if !u.QueryServiceAfter.Equal(u.Query.Service) {
		internal = svc(u.QueryServiceAfter)
	}
	var what string
	switch u.Role {
	case query.NATRoleOutbound:
		what = "出访源转换：源 " + anyText(u.Query.Src) + " → 目的 " + anyText(u.Query.Dst) + svc(u.Query.Service) + "，源转换为 " + to
	case query.NATRolePublished:
		what = "被发布：公网 " + anyText(u.Query.Dst) + svc(u.Query.Service) + " ⇒ 内部 " + to + internal
	case query.NATRoleInbound:
		what = "入站目的转换：公网 " + anyText(u.Query.Dst) + svc(u.Query.Service) + " ⇒ 内部 " + to + internal
	case query.NATRolePool:
		what = "作为源转换地址：源 " + anyText(u.Query.Src) + " → 目的 " + anyText(u.Query.Dst) + svc(u.Query.Service) + " 出访时转换为 " + to
	case query.NATRoleExempt:
		what = "不转换（NAT 豁免）：源 " + anyText(u.Query.Src) + " → 目的 " + anyText(u.Query.Dst) + svc(u.Query.Service)
	case query.NATRoleUnset:
	}
	if u.Rule != nil {
		label += "，区域 " + zonePair(zoneList(u.From), zoneList(u.To))
	} else if u.Static != nil {
		label += "，内部源区域 " + zoneList(u.From) + "，映射可见区域 " + zoneList(u.MappedZones)
	}
	var scope []string
	if (u.Role == query.NATRoleInbound || u.Role == query.NATRolePublished) &&
		!u.Query.Src.Equal(traffic.AnyAddress()) && !u.Query.Src.Equal(traffic.AnyIPv4()) {
		scope = append(scope, "来源 "+u.Query.Src.String())
	}
	if u.VirtualRouter != "" {
		scope = append(scope, "虚拟路由 "+u.VirtualRouter)
	}
	if u.Egress != "" {
		scope = append(scope, "出接口 "+u.Egress)
	}
	line := what + "  [" + label + "，" + natStateText(u) + "]"
	if len(scope) > 0 {
		line += "\n    " + strings.Join(scope, "，")
	}
	return line
}

func natReviewText(issue string) string {
	switch issue {
	case "zone binding could not be verified":
		return "区域绑定存在冲突，或绑定分段超出核查范围"
	case "evaluation incomplete":
		return "查询范围未完整评估"
	case "security zones unresolved":
		return "缺少确定的安全区域"
	case "conditional forwarding or NAT":
		return "路径或前序 NAT 匹配条件待确认"
	case "no verified first match on a forwarding path":
		return "缺少可确认此映射的转发路径或首匹配依据"
	default:
		return zhReason(issue)
	}
}

func natStateText(u query.NATUse) string {
	switch u.State {
	case query.NATStateActive:
		return "已启用，未发现完整遮蔽"
	case query.NATStatePartiallyShadowed:
		return "查询范围被前面的规则 " + u.ShadowedBy + " 部分覆盖，其余命中本规则"
	case query.NATStateShadowed:
		return "查询范围被前面的规则 " + u.ShadowedBy + " 完全覆盖"
	case query.NATStateDisabled:
		return "已禁用"
	case query.NATStatePossible:
		if u.ConfirmedMatch {
			return "部分流量已命中，其余需确认"
		}
		return "可能匹配，配置不足以确认"
	case query.NATStateUnset:
	}
	return u.State.String()
}

// serviceText writes a service set, "任意" for every service.
func serviceText(s traffic.ServiceSet) string {
	if s.IsAny() {
		return "任意"
	}
	return s.String()
}

func anyText(s traffic.AddressSet) string {
	if s.IsEmpty() {
		return "未解析地址"
	}
	if s.Equal(traffic.AnyAddress()) || s.Equal(traffic.AnyIPv4()) {
		return "任意"
	}
	return s.String()
}
