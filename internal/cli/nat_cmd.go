package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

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
