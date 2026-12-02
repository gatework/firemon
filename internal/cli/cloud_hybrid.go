package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/traffic"
	cloud "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

type hybridAccess struct {
	Physical searchReport       `json:"physical"`
	Cloud    *cloudAccessReport `json:"cloud,omitempty"`
	Handoff  string             `json:"handoff"`
	Review   string             `json:"review,omitempty"`
}

// hybridSearch correlates the physical egress tuple with the cloud table's
// protected public endpoint. It prints a scoped review when the handoff is ambiguous.
func (o *options) hybridSearch(cmd *cobra.Command, f checkFlags) error {
	if err := cloudFlags(cmd, "device-config", "vendor", "timezone", "predefined-service", "from-zone", "to-zone", "virtual-router", "src", "dst", "service", "no-design", "require-explicit", "verbose", "strict", "description", "name"); err != nil {
		return err
	}
	physical, platforms, fws, err := o.checkFleet(cmd)
	if err != nil {
		return err
	}
	inputs := intakeOptions(platforms, fws)
	req, err := intake.Parse(f.src, f.dst, f.service, inputs)
	if err != nil {
		return &usageError{err}
	}
	if len(req.DstDomains)+len(req.Applications) > 0 {
		return &usageError{errors.New("跨边界交接需要 IP 地址和协议端口")}
	}
	f.format, f.plan = o.format, !f.noDesign
	a, err := o.answer(cmd, f, physical, platforms, fws, inputs)
	if err != nil {
		return err
	}
	s, err := o.cloudRead(cmd)
	if err != nil {
		return err
	}
	original := traffic.Space{Src: req.Src, Dst: req.Dst, Service: req.Service}
	wire, reason := hybridArrival(a.trace, original, s.Target)
	r := hybridAccess{Physical: a.rep, Review: reason}
	if reason == "" {
		r.Handoff = fmt.Sprintf("%s → %s %s", wire.Src.String(), wire.Dst.String(), wire.Service.String())
		explicit, _ := cmd.Flags().GetBool("require-explicit")
		i := cloud.Intent{Source: wire.Src.String(), Destination: wire.Dst.String(), Service: wire.Service.String(), Action: "accept", RequireExplicit: explicit, Description: f.description}
		cloudReport, err := o.cloudAssess(cmd.Context(), s, i, f.verbosity)
		if err != nil {
			return err
		}
		r.Cloud = &cloudReport
		if !f.noDesign && r.cloudChange() && cloudReport.Decision.Verdict != "indeterminate" {
			if !wire.Equal(original) {
				r.Review = "云端看到转换后的流量。请核实共享映射的其他来源，再审批云策略范围。"
			} else if err := o.designCloud(cmd, s, r.Cloud, ""); err != nil {
				return err
			}
		}
	}
	if err = o.printHybrid(cmd, r); err != nil {
		return err
	}
	if r.Review != "" || r.Physical.NeedsReview || r.Cloud == nil || r.Cloud.Decision.Verdict == "indeterminate" || r.Cloud.Review != "" {
		return errUndecided
	}
	if r.cloudChange() {
		return errNotAllowed
	}
	return r.Physical.exit()
}

func (r hybridAccess) cloudChange() bool {
	return r.Cloud != nil && (r.Cloud.Decision.Verdict != "allowed" || r.Cloud.Intent.RequireExplicit && r.Cloud.Decision.Default)
}

func hybridArrival(tr inventory.Trace, original traffic.Space, t cloud.Target) (traffic.Space, string) {
	var empty traffic.Space
	if t.Boundary != "internet" || t.Direction != "in" {
		return empty, "此方向需要独立的云到设备路由或网关转发证据。"
	}
	if len(tr.Crossings) != 1 || len(tr.Ambiguous)+len(tr.ZonesNeeded)+len(tr.BridgeAssumed) > 0 {
		return empty, "设备到公网边界的路径尚未唯一定位。"
	}
	c := tr.Crossings[0]
	if c.Incomplete || c.ForwardingIssue != "" || len(c.ZoneConflicts) != 0 || len(c.Paths) != 1 {
		return empty, "设备缺少一条覆盖完整请求的确定转发路径。"
	}
	p := c.Paths[0]
	if !p.Original.Equal(original) || p.Egress == "" || len(p.NATUncertain)+len(p.Conditions) > 0 {
		return empty, "设备出口、地址转换或转发条件仍需核实。"
	}
	x := p.Translations()
	if len(x) == 0 {
		return p.Original, ""
	}
	if len(x) == 1 && x[0].Original.Equal(original) {
		return x[0].Translated, ""
	}
	return empty, "请求在设备上拆分为不同的转换范围，需按实际流量逐项核实。"
}

func (o *options) printHybrid(cmd *cobra.Command, r hybridAccess) error {
	if o.json {
		return writeJSON(cmd, r)
	}
	if _, err := fmt.Fprintln(cmd.OutOrStdout(), "物理防火墙"); err != nil {
		return err
	}
	if err := o.writeReport(cmd, o.format, r.Physical, reportView{single: true}); err != nil {
		return err
	}
	if r.Review != "" {
		if _, err := fmt.Fprintln(cmd.OutOrStdout(), "跨边界路径待复核　"+r.Review); err != nil {
			return err
		}
	}
	if r.Cloud == nil {
		return nil
	}
	if _, err := fmt.Fprintln(cmd.OutOrStdout(), "设备出口 → 云互联网入站　"+r.Handoff); err != nil {
		return err
	}
	return o.printCloudAccess(cmd, *r.Cloud)
}
