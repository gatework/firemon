package cli

import (
	"errors"
	"maps"
	"slices"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func newNATCmd(o *options) *cobra.Command {
	var ip, service string
	cmd := &cobra.Command{
		Use:     "nat --ip 地址 [--service 服务]",
		Short:   "追查内外地址的源 NAT、目的 NAT 和静态映射",
		Long:    "输入内部地址查看出访转换或对外发布，输入公网地址反查内部服务器、映射端口或地址池。报告给出配置中的映射、规则顺序及遮蔽状态。要核对具体连接经过哪些区域、是否放通，请用 firemon search。",
		Example: "  firemon nat --environment lab --select id=edge-a --offline --ip 172.16.0.10\n  firemon nat --environment lab --topology fleet.yml --ip 198.51.100.80 --service tcp/80",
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
			return o.natLookup(cmd, addr, svc)
		},
	}
	cmd.Flags().StringVar(&ip, "ip", "", "要查的地址：内部地址或公网地址，IP、网段或范围")
	cmd.Flags().StringVar(&service, "service", "", "只看该服务，例如 tcp/443（默认全部）")
	return cmd
}

// natFirewall is the JSON form of one firewall's NAT entries.
type natFirewall struct {
	Firewall  string           `json:"firewall"`
	Evaluated inventory.Device `json:"evaluated_member"`
	Entries   []query.NATUse   `json:"entries"`
}

func (o *options) natLookup(cmd *cobra.Command, addr traffic.AddressSet, svc traffic.ServiceSet) error {
	inv, _, fws, err := o.checkFleet(cmd)
	if err != nil {
		return err
	}
	out := make([]natFirewall, 0, len(fws))
	var entries, targets int
	for _, name := range slices.Sorted(maps.Keys(fws)) {
		uses := query.New(fws[name], query.Options{Now: o.deps.Now}).NATLookup(addr, svc)
		if len(uses) > 0 {
			entries += len(uses)
			targets++
		} else {
			uses = []query.NATUse{}
		}
		out = append(out, natFirewall{Firewall: name, Evaluated: inv.Devices(name)[0], Entries: uses})
	}
	if o.json {
		return o.writeReadResult(cmd, out)
	}
	p := &printer{w: cmd.OutOrStdout()}
	if entries == 0 {
		p.f("没有 NAT 规则或静态映射涉及 %s\n", addr)
		return p.err
	}
	p.f("结论：%s 涉及 %d 个防火墙或 HA 集群的 %d 项 NAT 映射记录\n", addr, targets, entries)
	for _, f := range out {
		if len(f.Entries) == 0 {
			continue
		}
		p.f("\n■ %s", f.Firewall)
		if member := f.Evaluated.Label(); member != f.Firewall {
			p.f("（评估成员 %s）", member)
		}
		p.f("\n")
		for _, u := range f.Entries {
			p.f("  %s\n", natUseText(u))
		}
	}
	return p.err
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
		to = "出接口地址"
		if u.Interface != "" {
			to = u.Interface + " 的接口地址"
		}
	}
	// The internal service, when the rule translates the port.
	internal := ""
	if !u.Service.Equal(u.Match.Service) {
		internal = svc(u.Service)
	}
	var what string
	switch u.Role {
	case query.NATRoleOutbound:
		what = "出访源转换：源 " + anyText(u.Match.Src) + " → 目的 " + anyText(u.Match.Dst) + svc(u.Match.Service) + "，源转换为 " + to
	case query.NATRolePublished:
		what = "被发布：公网 " + anyText(u.Match.Dst) + svc(u.Match.Service) + " ⇒ 内部 " + to + internal
	case query.NATRoleInbound:
		what = "入站目的转换：公网 " + anyText(u.Match.Dst) + svc(u.Match.Service) + " ⇒ 内部 " + to + internal
	case query.NATRolePool:
		what = "作为源转换地址：源 " + anyText(u.Match.Src) + " → 目的 " + anyText(u.Match.Dst) + " 出访时转换为 " + to
	case query.NATRoleExempt:
		what = "不转换（NAT 豁免）：源 " + anyText(u.Match.Src) + " → 目的 " + anyText(u.Match.Dst) + svc(u.Match.Service)
	case query.NATRoleUnset:
	}
	if u.Rule != nil {
		spec := u.Rule.Spec()
		label += "，区域 " + zonePair(zoneList(spec.From), zoneList(spec.To))
	} else if u.Static != nil {
		spec := u.Static.Spec()
		label += "，内部源区域 " + zoneList(spec.From) + "，映射可见区域 " + zoneList(spec.Zones)
	}
	return what + "  [" + label + "，" + natStateText(u) + "]"
}

func natStateText(u query.NATUse) string {
	switch u.State {
	case query.NATStateActive:
		return "已启用，未发现完整遮蔽"
	case query.NATStateShadowed:
		return "被前面的规则 " + u.ShadowedBy + " 完全覆盖"
	case query.NATStateDisabled:
		return "已禁用"
	case query.NATStatePossible:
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
	if s.Equal(traffic.AnyAddress()) || s.Equal(traffic.AnyIPv4()) {
		return "任意"
	}
	return s.String()
}
