package cli

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func newNATCmd(o *options) *cobra.Command {
	var ip, service, src, dst, vr string
	var addr traffic.AddressSet
	var scope query.Request
	var verbose natVerbosity
	cmd := &cobra.Command{
		Use:     "nat --ip 地址",
		Short:   "查 IP 的出站转换和公网映射",
		Long:    "用本地配置查 IP 的出站转换和公网映射，默认只显示路径上首条命中的转换。",
		Example: "  firemon nat --ip 10.248.110.1",
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 {
				return &usageError{errors.New("不接受位置参数：请用 --ip 地址")}
			}
			if strings.TrimSpace(ip) == "" {
				return &usageError{errors.New("需要 --ip 指定要查的地址")}
			}
			var err error
			addr, err = traffic.ParseAddressSet(ip)
			if err != nil {
				return &usageError{errors.New("--ip 无法识别：请写 IP、网段或范围")}
			}
			scope.VirtualRouter = vr
			if cmd.Flags().Changed("service") {
				if scope.Service, err = intake.ParseService(service); err != nil {
					return &usageError{errors.New("--service 无法识别，请填写端口或协议/端口")}
				}
			}
			if cmd.Flags().Changed("src") {
				if scope.Src, err = traffic.ParseAddressSet(src); err != nil {
					return &usageError{errors.New("--src 无法识别：请指定转换前的源 IP、网段或范围")}
				}
			}
			if cmd.Flags().Changed("dst") {
				if scope.Dst, err = traffic.ParseAddressSet(dst); err != nil {
					return &usageError{errors.New("--dst 无法识别：请指定转换前的目的 IP、网段或范围")}
				}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.cloudInput() {
				return o.cloudNAT(cmd, addr, scope)
			}
			return o.natLookup(cmd, addr, scope, verbose.level)
		},
	}
	cmd.Flags().StringVar(&ip, "ip", "", "要查的内网或公网地址，支持网段和范围")
	cmd.Flags().StringVar(&service, "service", "", "限定端口或协议/端口，如 443、udp/53")
	cmd.Flags().StringVar(&vr, "virtual-router", "", "仅核查指定虚拟路由器（默认逐个核查）")
	cmd.Flags().StringVar(&src, "src", "", "限定转换前的源地址，例如访问已发布服务的客户端")
	cmd.Flags().StringVar(&dst, "dst", "", "限定访问的目的地址")
	cmd.Flags().BoolP("verbose", "v", false, "展开命中规则和路径，-vv 查看相关候选规则")
	flag := cmd.Flags().Lookup("verbose")
	verbose.Value, flag.Value = flag.Value, &verbose
	return cmd
}

// Keep the existing boolean flag contract for scripts and count repeated -v.
type natVerbosity struct {
	pflag.Value
	level int
}

func (v *natVerbosity) Set(value string) error {
	if err := v.Value.Set(value); err != nil {
		return err
	}
	if v.String() == "true" {
		v.level++
	} else {
		v.level = 0
	}
	return nil
}

func (o *options) natLookup(cmd *cobra.Command, addr traffic.AddressSet, scope query.Request, verbosity int) error {
	inv, _, _, err := o.checkFleet(cmd)
	if err != nil {
		return err
	}
	result, err := inv.LookupNAT(cmd.Context(), inventory.NATQuery{Address: addr, Source: scope.Src, Destination: scope.Dst, Service: scope.Service, VirtualRouter: scope.VirtualRouter, IncludeRules: verbosity > 1})
	if err != nil {
		return err
	}
	if scope.VirtualRouter != "" && result.CheckedMembers == 0 && len(o.missingConfigs) == 0 {
		return &usageError{fmt.Errorf("所选防火墙均未配置虚拟路由器 %q", scope.VirtualRouter)}
	}
	if o.json {
		err = o.writeNATResult(cmd, result)
	} else {
		p := &printer{w: cmd.OutOrStdout()}
		o.printAddressMappings(cmd, p, result.Mappings, addr, result.CheckedMembers, len(result.Candidates) > 0, verbosity)
		if verbosity > 1 {
			for _, member := range result.RuleEvidence {
				o.printNATFirewall(cmd, p, member)
			}
		} else if verbosity == 1 && len(result.Mappings) == 0 {
			for _, member := range result.Candidates {
				o.printNATFirewall(cmd, p, member)
			}
		}
		for _, gap := range result.CoverageGaps {
			if gap.Member == "" {
				p.f("证据缺口：%s\n", issueText(access.ReviewIssue{Code: access.IncompleteEvidence, Detail: gap.Reason, ClusterID: gap.ClusterID}))
			}
		}
		if len(o.missingConfigs) > 0 {
			p.f("未核查（缺少设备配置）：%s\n", strings.Join(o.missingConfigs, "、"))
		}
		err = p.err
	}
	if err != nil {
		return err
	}
	if len(o.missingConfigs) > 0 || len(result.CoverageGaps) > 0 || len(result.Mappings) == 0 && len(result.Candidates) > 0 {
		return errUndecided
	}
	return nil
}

func (o *options) writeNATResult(cmd *cobra.Command, result inventory.NATResult) error {
	members := make(map[string]bool)
	for _, group := range [][]inventory.MemberNATResult{result.Mappings, result.Candidates, result.RuleEvidence} {
		for _, row := range group {
			members[row.EvaluatedMember.Name] = true
			members[row.EvaluatedMember.Host] = true
		}
	}
	delete(members, "")
	evidence := make([]readEvidence, 0)
	if o.evidence != nil && len(o.fleetEvidence) == 0 {
		evidence = append(evidence, *o.evidence)
	}
	for _, e := range o.fleetEvidence {
		if len(o.fleetEvidence) == 1 || e.Failure != "" || members[e.Device] || members[e.identity.Mgmt.String()] {
			evidence = append(evidence, e)
		}
	}
	return writeResult(cmd, struct {
		inventory.NATResult

		TargetKind     string   `json:"target_kind"`
		MissingMembers []string `json:"missing_members,omitempty"`
	}{NATResult: result, TargetKind: "device", MissingMembers: o.missingConfigs}, evidence)
}

func (o *options) printAddressMappings(cmd *cobra.Command, p *printer, out []inventory.MemberNATResult, addr traffic.AddressSet, checked int, unresolved bool, verbosity int) {
	for _, f := range out {
		p.f("%s\n", f.EvaluatedMember.Label())
		var headings []string
		basis := make(map[string][]string)
		rules := make(map[string][]query.NATUse)
		for _, u := range f.Entries {
			heading, basisLine := natMappingText(u, len(f.Entries) > 1)
			rules[heading] = append(rules[heading], u)
			if _, ok := basis[heading]; !ok {
				headings = append(headings, heading)
			}
			if !slices.Contains(basis[heading], basisLine) {
				basis[heading] = append(basis[heading], basisLine)
			}
		}
		for _, heading := range headings {
			p.f("  %s\n", heading)
			for _, line := range basis[heading] {
				p.f("    %s\n", line)
			}
			if verbosity == 1 {
				o.printMatchedNAT(cmd, p, f.EvaluatedMember, rules[heading])
			}
		}
		if verbosity == 1 {
			p.f("  配置依据：%s\n", configurationEvidence(f.EvaluatedMember.Evidence))
		}
	}
	if len(out) == 0 && unresolved {
		p.f("%s 的 NAT 映射无法从当前配置确定。", addr)
		if verbosity == 0 {
			p.f("用 -v 查看相关规则。")
		}
		p.f("\n")
	} else if len(out) == 0 {
		p.f("%s 在已核查的 %d 个防火墙或 HA 集群中未命中 NAT 映射。\n", addr, checked)
	}
}

func (o *options) printMatchedNAT(cmd *cobra.Command, p *printer, member inventory.Device, entries []query.NATUse) {
	type ruleKey struct {
		vr     string
		rule   *firemon.NATRule
		static *firemon.StaticMapping
	}
	seen := make(map[ruleKey]bool)
	for _, u := range entries {
		p.f("    命中范围  源 %s → 目的 %s，服务 %s，虚拟路由 %s\n", natAddressSummary(u.Query.Src), natAddressSummary(u.Query.Dst), serviceText(u.Query.Service), u.VirtualRouter)
		key := ruleKey{u.VirtualRouter, u.Rule, u.Static}
		if !seen[key] {
			printNATSource(p, u)
			seen[key] = true
		}
		if next := o.natAccessCommand(cmd, member, u); next != "" {
			p.f("    访问复核：%s\n", next)
		}
	}
}

func printNATSource(p *printer, u query.NATUse) {
	if len(u.SourceLines) == 0 {
		p.f("    当前配置未记录规则原文\n")
		return
	}
	p.f("    规则原文\n")
	p.commandLines("      ", u.ObjectLines)
	p.commandLines("      ", u.SourceLines)
}

func natMappingText(u query.NATUse, split bool) (string, string) {
	translated := natTranslatedText(u)
	var line, peerLabel string
	var peer traffic.AddressSet
	var details []string
	switch u.Role {
	case query.NATRoleOutbound, query.NATRolePool:
		line = "出站 SNAT  " + anyText(u.Query.Src) + " → " + translated
		if u.Role == query.NATRolePool {
			line = "源转换地址  " + translated
			details = append(details, "来源 "+natAddressSummary(u.Query.Src))
		}
		peerLabel, peer = "目的", u.Query.Dst
		if !u.Query.Service.IsAny() {
			details = append(details, serviceText(u.Query.Service))
		}
	case query.NATRolePublished, query.NATRoleInbound:
		line = "公网 DNAT  " + anyText(u.Query.Dst) + natServiceText(u.Query.Service) + " → " + translated + natServiceText(u.QueryServiceAfter)
		peerLabel, peer = "来源", u.Query.Src
	case query.NATRoleExempt:
		line = "NAT 豁免  " + anyText(u.Query.Src) + " → " + anyText(u.Query.Dst) + natServiceText(u.Query.Service)
	case query.NATRoleUnset:
		return "", ""
	}
	line += natTranslationKind(u)
	if !peer.IsEmpty() && !anyAddress(peer) && (split || len(peer.Ranges()) <= 3) {
		details = append(details, peerLabel+" "+natAddressSummary(peer))
	}
	hit := u.FirstMatches[0]
	exit := hit.EgressZone
	switch {
	case exit != "" && hit.EgressInterface != "":
		exit += "（" + hit.EgressInterface + "）"
	case exit == "":
		exit = hit.EgressInterface
	}
	if exit != "" {
		line += "  出口 " + exit
	}
	if hit.PolicyRouteID != "" {
		details = append(details, "策略路由 "+hit.PolicyRouteID)
	}
	label := "NAT 规则 "
	if u.Static != nil {
		label = "静态 NAT "
	}
	rule := "首条命中 " + label + u.RuleID + "（第 " + itoa(u.RuleNumber) + " 条）"
	details = append(details, rule)
	return line, strings.Join(details, "，")
}

func natTranslationKind(u query.NATUse) string {
	if u.Bidirectional {
		return "（双向静态）"
	}
	if u.Rule == nil || u.Translated.IsEmpty() {
		return ""
	}
	_, single := u.Translated.Single()
	switch {
	case u.FixedAddress:
		return "（静态）"
	case !single:
		return "（动态地址池）"
	case u.PortTranslation:
		return "（动态 PAT）"
	case u.Side == firemon.NATKindSource:
		return "（动态）"
	default:
		return ""
	}
}

func natAddressSummary(s traffic.AddressSet) string {
	if n := len(s.Ranges()); n > 3 {
		return fmt.Sprintf("%d 个地址段（-vv 查看明细）", n)
	}
	return anyText(s)
}

func (o *options) printNATFirewall(cmd *cobra.Command, p *printer, f inventory.MemberNATResult) {
	p.f("\n相关规则 · %s", cmp.Or(f.ClusterID, f.EvaluatedMember.Label()))
	if member := f.EvaluatedMember.Label(); f.ClusterID != "" && member != f.ClusterID {
		p.f("（评估成员 %s）", member)
	}
	p.f("  已核查虚拟路由器 %s\n", strings.Join(f.VirtualRouters, "、"))
	p.f("  配置依据：%s\n", configurationEvidence(f.EvaluatedMember.Evidence))
	for _, u := range f.Entries {
		p.f("  %s\n", natUseText(u))
		p.f("    转换前复核范围：源 %s → 目的 %s，服务 %s\n", anyText(u.Query.Src), anyText(u.Query.Dst), serviceText(u.Query.Service))
		for _, hit := range u.FirstMatches {
			p.f("    首条命中：源 %s → 目的 %s，服务 %s", anyText(hit.Before.Src), anyText(hit.Before.Dst), serviceText(hit.Before.Service))
			if !hit.Address.IsEmpty() {
				p.f("，转换为 %s", hit.Address)
			}
			if hit.EgressInterface != "" {
				p.f("，出接口 %s", hit.EgressInterface)
			}
			if hit.PolicyRouteID != "" {
				p.f("，策略路由 %s", hit.PolicyRouteID)
			}
			p.f("\n")
		}
		for _, issue := range u.Review {
			p.f("    需确认：%s\n", natReviewText(issue))
		}
		printNATSource(p, u)
		if next := o.natAccessCommand(cmd, f.EvaluatedMember, u); next != "" {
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
	label := "NAT 规则 " + u.RuleID
	if u.Static != nil {
		label = "静态 NAT " + u.RuleID
	}
	if u.RuleNumber > 0 {
		label += "（第 " + itoa(u.RuleNumber) + " 条）"
	}
	to := natTranslatedText(u)
	// The internal service, when the rule translates the port.
	internal := ""
	if !u.QueryServiceAfter.Equal(u.Query.Service) {
		internal = natServiceText(u.QueryServiceAfter)
	}
	var what string
	switch u.Role {
	case query.NATRoleOutbound:
		what = "出访源转换：源 " + anyText(u.Query.Src) + " → 目的 " + anyText(u.Query.Dst) + natServiceText(u.Query.Service) + "，源转换为 " + to
	case query.NATRolePublished:
		what = "被发布：公网 " + anyText(u.Query.Dst) + natServiceText(u.Query.Service) + " ⇒ 内部 " + to + internal
	case query.NATRoleInbound:
		what = "入站目的转换：公网 " + anyText(u.Query.Dst) + natServiceText(u.Query.Service) + " ⇒ 内部 " + to + internal
	case query.NATRolePool:
		what = "作为源转换地址：源 " + anyText(u.Query.Src) + " → 目的 " + anyText(u.Query.Dst) + natServiceText(u.Query.Service) + " 出访时转换为 " + to
	case query.NATRoleExempt:
		what = "不转换（NAT 豁免）：源 " + anyText(u.Query.Src) + " → 目的 " + anyText(u.Query.Dst) + natServiceText(u.Query.Service)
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
	if u.EgressInterface != "" {
		scope = append(scope, "出接口 "+u.EgressInterface)
	}
	line := what + "  [" + label + "，" + natStateText(u) + "]"
	if len(scope) > 0 {
		line += "\n    " + strings.Join(scope, "，")
	}
	return line
}

func natServiceText(s traffic.ServiceSet) string {
	if s.IsAny() || s.IsEmpty() {
		return ""
	}
	return " " + serviceText(s)
}

func natTranslatedText(u query.NATUse) string {
	if !u.Translated.IsEmpty() {
		return u.Translated.String()
	}
	if u.Mode == firemon.TranslationModeInterface {
		return strings.TrimSpace(u.Interface + " 接口地址待确认")
	}
	return "未解析地址"
}

func natReviewText(issue string) string {
	switch issue {
	case "zone binding could not be verified":
		return "区域绑定存在冲突，或绑定分段超出核查范围"
	case "evaluation incomplete":
		return "查询范围未完整评估"
	case "security zones unresolved":
		return "缺少确定的安全区域"
	case "address ownership unresolved":
		return "多个路由归属同样匹配，无法定位流量经过的防火墙或虚拟路由器"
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
	if anyAddress(s) {
		return "任意"
	}
	return s.String()
}

func anyAddress(s traffic.AddressSet) bool {
	return s.Equal(traffic.AnyAddress()) || s.Equal(traffic.AnyIPv4()) || s.Equal(traffic.AnyIPv6())
}
