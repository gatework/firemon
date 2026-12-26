package cli

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
	cloud "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

type hybridAccess struct {
	TargetKind  string             `json:"target_kind"`
	Physical    searchReport       `json:"physical"`
	Cloud       *cloudAccessReport `json:"cloud,omitempty"`
	Handoff     string             `json:"handoff"`
	Review      string             `json:"review,omitempty"`
	Verdict     string             `json:"verdict"`
	Flows       *cloudFlows        `json:"flow_matrix"`
	EvaluatedAt time.Time          `json:"evaluated_at,omitzero"`
}

// hybridSearch correlates the physical egress tuple with the cloud table's
// protected public endpoint. It prints a scoped review when the handoff is ambiguous.
func (o *options) hybridSearch(cmd *cobra.Command, f checkFlags) error {
	if err := cloudFlags(cmd, "device-config", "vendor", "timezone", "predefined-service", "from-zone", "to-zone", "virtual-router",
		"src", "dst", "service", "at", "no-design", "require-explicit", "verbose", "strict", "override-deny", "description", "name", "flow-page"); err != nil {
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
	if cloudSameEndpoint(req) {
		return o.printSameCloudEndpoint(cmd, f, req, "hybrid")
	}
	f.format = o.format
	a, err := o.answer(cmd, f, physical, platforms, fws, inputs)
	if err != nil {
		return err
	}
	s, err := o.cloudRead(cmd)
	if err != nil {
		return err
	}
	original := traffic.Space{Src: req.Src, Dst: req.Dst, Service: req.Service}
	r := hybridAccess{TargetKind: "hybrid", Physical: a.rep, Verdict: "indeterminate", EvaluatedAt: f.evaluatedAt}
	handoff, reason := hybridArrival(a.trace, original, s.Target)
	r.Review = reason
	evaluate := unprovenCloudFlow
	if r.Review == "" {
		evaluate, err = o.assessHybrid(cmd, f, s, &r, handoff)
		if err != nil {
			return err
		}
		r.Verdict, err = evaluate(original)
		if err != nil {
			return err
		}
		if r.Cloud.Decision.Verdict == "indeterminate" && r.Verdict == "allowed" {
			r.Verdict = "indeterminate"
		}
		if r.Verdict == "indeterminate" && !r.needsReview() {
			r.Review = "跨边界流量的匹配范围尚未完整核实。"
		}
	}
	r.Flows, err = assessCloudFlows(req, f.flowPage, r.Verdict, evaluate)
	if err != nil {
		return err
	}
	if r.needsReview() {
		r.suppressChanges()
	}
	view := reportView{access: f.noDesign, detail: f.verbosity >= 1, verbose: f.verbosity >= 2, markdown: o.format == formatMarkdown}
	if err := o.printHybrid(cmd, &r, view); err != nil {
		return err
	}
	return r.exit()
}

func (o *options) assessHybrid(cmd *cobra.Command, f checkFlags, s cloud.Snapshot, r *hybridAccess, h hybridHandoff) (cloudFlowEvaluatorFunc, error) {
	wire := h.translation.Translated
	r.Handoff = fmt.Sprintf("%s → %s %s", wire.Src.String(), wire.Dst.String(), wire.Service.String())
	explicit, _ := cmd.Flags().GetBool("require-explicit")
	intent := cloudPart(cloud.Intent{Action: "accept", RequireExplicit: explicit, OverrideDeny: f.overrideDeny, Description: f.description}, wire)
	evaluate := o.cloudEvaluator(cmd.Context(), s)
	cr, err := assessCloud(s, intent, f.verbosity, o.json || !f.noDesign, evaluate)
	if err != nil {
		return nil, err
	}
	cr.EvaluatedAt = f.evaluatedAt
	h.returnToOriginal(cr.MatchedTraffic)
	r.Cloud = &cr
	if !f.noDesign && !r.needsReview() && r.cloudChange() {
		switch {
		case !wire.Equal(h.translation.Original):
			r.Review = "云端看到转换后的流量。请核实共享映射的其他来源，再审批云策略范围。"
		default:
			if err := o.designCloud(cmd, s, r.Cloud, ""); err != nil {
				return nil, err
			}
		}
	}
	return h.evaluate(cr.Decision.Verdict, cloudFlowEvaluator(intent, evaluate)), nil
}

func (r *hybridAccess) cloudChange() bool {
	return r.Cloud != nil && r.Cloud.changeRequired()
}

func (r *hybridAccess) needsReview() bool {
	return r.Review != "" || r.Physical.NeedsReview || r.Cloud == nil || r.Cloud.Decision.Verdict == "indeterminate" || r.Cloud.Review != ""
}

func (r *hybridAccess) hasVerifiedChanges() bool {
	return r.Physical.Disposition == "verified_change" || r.Cloud != nil && r.Cloud.Forward != ""
}

func (r *hybridAccess) exit() error {
	switch {
	case r.needsReview():
		return errUndecided
	case r.cloudChange():
		return errFindings
	default:
		return r.Physical.exit()
	}
}

func (r *hybridAccess) suppressChanges() {
	for i := range r.Physical.Firewalls {
		f := &r.Physical.Firewalls[i]
		f.Plan, f.Planned, f.Risks, f.Scripts, f.ChangeScopes, f.Artifact = nil, nil, nil, nil, nil, ""
	}
	for i := range r.Physical.Devices {
		d := &r.Physical.Devices[i]
		d.Added, d.Modified, d.Risks = nil, nil, nil
		d.Designed = false
		d.Unplanned = ""
	}
	if r.Physical.Disposition == "verified_change" {
		r.Physical.Disposition = "change_required"
	}
	if r.Cloud != nil {
		r.Cloud.Forward, r.Cloud.Rollback = "", ""
	}
}

type hybridHandoff struct {
	path        *query.Path
	translation query.Translation
}

func hybridArrival(tr inventory.Trace, original traffic.Space, t cloud.Target) (hybridHandoff, string) {
	var empty hybridHandoff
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
	p := &c.Paths[0]
	if !p.Original.Equal(original) || p.Egress == "" || p.Incomplete || len(p.NATUncertain)+len(p.Conditions) > 0 {
		return empty, "设备出口、地址转换或转发条件仍需核实。"
	}
	x := p.Translations()
	if len(x) == 0 {
		h := hybridHandoff{path: p, translation: query.Translation{Original: original, Translated: original}}
		if h.hasVariableNAT(original) {
			return empty, "设备的转换地址范围相同，但单个报文的出口地址仍需核实。"
		}
		return h, ""
	}
	if len(x) == 1 && x[0].Original.Equal(original) {
		return hybridHandoff{path: p, translation: x[0]}, ""
	}
	return empty, "请求在设备上拆分为不同的转换范围，需按实际流量逐项核实。"
}

func (o *options) printHybrid(cmd *cobra.Command, r *hybridAccess, view reportView) error {
	if o.json {
		return writeJSON(cmd, r)
	}
	p := &printer{w: cmd.OutOrStdout()}
	current := "当前访问：" + cloudVerdict(r.Verdict)
	if !view.access {
		disposition := "无需变更"
		switch {
		case r.needsReview():
			disposition = "需确认"
		case r.hasVerifiedChanges():
			disposition = "需调整策略（方案已验证）"
		}
		current = disposition + "。" + current
	}
	o.cloudHeading(p, "结论", current)
	o.printCloudTime(p, r.EvaluatedAt)
	r.Flows.print(p, view)
	if view.access && !view.detail {
		if r.needsReview() || r.Verdict == "indeterminate" {
			p.f("需复核跨边界路径、策略条件或防护范围。\n")
		}
		if premises := premisesShort(r.Physical.Premises); premises != "" {
			o.cloudHeading(p, "前提", premises)
		}
		if r.Cloud != nil && r.Cloud.Intent.RequireExplicit && r.Cloud.Decision.Default {
			p.f("申请要求由显式策略覆盖，当前部分或全部流量由缺省动作决定。\n")
		}
		return p.err
	}
	for _, why := range slices.Compact([]string{r.Review, r.Physical.ReviewReason}) {
		if why != "" {
			o.cloudHeading(p, "待复核", why)
		}
	}
	deviceProse(p, view.markdown, func(out *printer) {
		printPremises(out, r.Physical.Assessment, deviceLabels(r.Physical.Assessment), view.verbose)
		if !view.access {
			printPendingScopes(out, r.Physical.Assessment)
		}
	})
	for _, f := range r.Physical.Firewalls {
		o.cloudHeading(p, "物理防火墙", firewallLabel(f)+"　"+firewallVerdict(f))
		printDeviceWorkflow(p, f, view)
	}
	if r.Cloud != nil {
		o.cloudHeading(p, "设备出口 → 云互联网入站", r.Handoff)
		o.cloudHeading(p, "云端策略", cloudVerdict(r.Cloud.Decision.Verdict))
		o.printCloudTable(p, *r.Cloud, &view)
	}
	return p.err
}
