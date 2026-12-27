package cli

import (
	"cmp"
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/store/disk"

	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/traffic"
	cloud "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

type cloudAccessReport struct {
	EvaluationMode string                       `json:"evaluation_mode"`
	TargetKind     string                       `json:"target_kind"`
	Target         cloud.Target                 `json:"target"`
	Intent         cloud.Intent                 `json:"intent"`
	Decision       cloud.Decision               `json:"decision"`
	Baseline       string                       `json:"baseline"`
	Rules          []string                     `json:"matched_policies,omitempty"`
	Possible       []string                     `json:"possible_policies,omitempty"`
	Books          []string                     `json:"referenced_books,omitempty"`
	Forward        string                       `json:"forward,omitempty"`
	Rollback       string                       `json:"rollback,omitempty"`
	Artifact       string                       `json:"artifact,omitempty"`
	Review         string                       `json:"review,omitempty"`
	Evidence       *cloud.Snapshot              `json:"evidence,omitempty"`
	Flows          *cloudFlows                  `json:"flow_matrix,omitempty"`
	EvaluatedAt    time.Time                    `json:"evaluated_at,omitzero"`
	MatchedTraffic []workflow.CloudMatchTraffic `json:"matched_traffic,omitempty"`
}

func (o *options) cloudAccess(cmd *cobra.Command) error {
	return o.runCloudAccess(cmd, nil)
}

func (o *options) cloudSearch(cmd *cobra.Command, f checkFlags) error {
	return o.runCloudAccess(cmd, &f)
}

func (o *options) runCloudAccess(cmd *cobra.Command, search *checkFlags) error {
	flags := []string{"src", "dst", "service", "name", "description", "plan-out", "no-design", "verbose", "require-explicit", "strict", "journal"}
	if search != nil {
		flags = append(flags, "at", "flow-page", "override-deny")
	}
	if err := cloudFlags(cmd, flags...); err != nil {
		return err
	}
	in, intent, err := cloudAccessInput(cmd)
	if err != nil {
		return err
	}
	if search != nil && cloudSameEndpoint(in) {
		return o.printSameCloudEndpoint(cmd, *search, in, "cloud")
	}
	noDesign := search != nil && search.noDesign
	out := stringFlag(cmd, "plan-out")
	s, err := o.cloudRead(cmd)
	if err != nil {
		return err
	}
	v, _ := cmd.Flags().GetCount("verbose")
	evaluate := o.cloudEvaluator(cmd.Context(), s)
	r, err := assessCloud(s, intent, v, true, evaluate)
	if err != nil {
		return err
	}
	if search != nil {
		r.EvaluatedAt = search.evaluatedAt
		r.Flows, err = assessCloudFlows(in, search.flowPage, r.Decision.Verdict, cloudFlowEvaluator(intent, evaluate))
		if err != nil {
			return err
		}
	}
	if !noDesign && r.Decision.Verdict != "indeterminate" && r.changeRequired() {
		if err := o.designCloud(cmd, s, &r, out); err != nil {
			return err
		}
	}
	view := reportView{access: noDesign, detail: v >= 1, verbose: v >= 2, markdown: o.format == formatMarkdown}
	if err := o.printCloudSearchAccess(cmd, r, view); err != nil {
		return err
	}
	return r.exit()
}

func (o *options) printSameCloudEndpoint(cmd *cobra.Command, f checkFlags, req intake.Request, targetKind string) error {
	const verdict = "same-endpoint"
	flows, err := assessCloudFlows(req, f.flowPage, verdict, unprovenCloudFlow)
	if err != nil {
		return err
	}
	if o.json {
		return writeJSON(cmd, cloudSearchReview{EvaluationMode: evaluationMode(f.strict), TargetKind: targetKind, Verdict: verdict, Disposition: "no_change", Flows: flows, EvaluatedAt: f.evaluatedAt})
	}
	p := &printer{w: cmd.OutOrStdout()}
	o.cloudHeading(p, "结论", "无需变更。"+cloudVerdict(verdict))
	o.printCloudTime(p, f.evaluatedAt)
	view := reportView{access: f.noDesign, detail: f.verbosity >= 1, markdown: o.format == formatMarkdown}
	if view.access || view.detail || f.flowPage > 0 {
		flows.print(p, view)
	} else {
		o.cloudHeading(p, "申请范围", cloudRequestScope(req, verdict).scope())
	}
	return p.err
}

func cloudAccessInput(cmd *cobra.Command) (intake.Request, cloud.Intent, error) {
	src, dst, svc := stringFlag(cmd, "src"), stringFlag(cmd, "dst"), stringFlag(cmd, "service")
	action := "accept"
	if cmd.Name() == "block" {
		if src == "" && dst == "" {
			return intake.Request{}, cloud.Intent{}, &usageError{errors.New("请指定要封堵的源或目的地址")}
		}
		src, dst, svc, action = cmp.Or(src, "any"), cmp.Or(dst, "any"), cmp.Or(svc, "any"), "drop"
	}
	in, err := intake.Parse(src, dst, svc, intake.Options{})
	if err != nil {
		return in, cloud.Intent{}, &usageError{err}
	}
	if len(in.DstDomains)+len(in.Applications) > 0 {
		return in, cloud.Intent{}, &usageError{errors.New("云策略需要可核对的源、目的 IP 和协议端口")}
	}
	explicit, _ := cmd.Flags().GetBool("require-explicit")
	override, _ := cmd.Flags().GetBool("override-deny")
	intent := cloud.Intent{Source: in.Src.String(), Destination: in.Dst.String(), Service: explicitProtocols(in.Service.String()), Action: action,
		Description: cmp.Or(stringFlag(cmd, "description"), stringFlag(cmd, "name")), OverrideDeny: override, RequireExplicit: explicit || action == "drop"}
	return in, intent, nil
}

type cloudEvaluator func(cloud.Intent, func(string, traffic.Region)) (cloud.Decision, error)

func (o *options) cloudEvaluator(ctx context.Context, s cloud.Snapshot) cloudEvaluator {
	evaluator := sync.OnceValue(func() *cloud.Evaluator { return cloud.NewEvaluator(s) })
	return func(i cloud.Intent, observe func(string, traffic.Region)) (cloud.Decision, error) {
		if err := ctx.Err(); err != nil {
			return cloud.Decision{}, err
		}
		return evaluator().Query(ctx, i, observe)
	}
}

func (o *options) cloudAssess(ctx context.Context, s cloud.Snapshot, i cloud.Intent, verbosity int) (cloudAccessReport, error) {
	return assessCloud(s, i, verbosity, true, o.cloudEvaluator(ctx, s))
}

func assessCloud(s cloud.Snapshot, i cloud.Intent, verbosity int, rawRules bool, evaluate cloudEvaluator) (cloudAccessReport, error) {
	var observe func(string, traffic.Region)
	var matched map[string]traffic.Region
	if verbosity > 0 || rawRules {
		matched = make(map[string]traffic.Region)
		observe = func(id string, match traffic.Region) { matched[id] = match }
	}
	d, err := evaluate(i, observe)
	if err != nil {
		return cloudAccessReport{}, err
	}
	key, err := s.Fingerprint()
	if err != nil {
		return cloudAccessReport{}, err
	}
	r := cloudAccessReport{EvaluationMode: "strict", TargetKind: "cloud", Target: s.Target, Intent: i, Decision: d, Baseline: key}
	if verbosity >= 2 {
		r.Evidence = &s
	}
	if verbosity > 0 || rawRules {
		r.addRules(s, matched)
	}
	return r, nil
}

func (r *cloudAccessReport) addRules(s cloud.Snapshot, matched map[string]traffic.Region) {
	rules := make(map[string]*cloud.Rule, len(s.Rules))
	for i := range s.Rules {
		rules[s.Rules[i].UUID] = &s.Rules[i]
	}
	referenced := map[string]bool{}
	render := func(ids []string, deciding bool) []string {
		var blocks []string
		for _, id := range ids {
			rule := rules[id]
			if rule == nil {
				continue
			}
			blocks = append(blocks, cloud.RenderRule(*rule))
			if deciding {
				r.MatchedTraffic = append(r.MatchedTraffic, workflow.CloudMatchTraffic{Rule: id, Original: matched[id].Spaces()})
			}
			if strings.EqualFold(rule.SourceType, "group") {
				referenced[rule.Source] = true
			}
			if strings.EqualFold(rule.DestinationType, "group") {
				referenced[rule.Destination] = true
			}
			if strings.EqualFold(rule.DestPortType, "group") {
				referenced[rule.DestPortGroup] = true
			}
		}
		return blocks
	}
	r.Rules, r.Possible = render(r.Decision.Matches, true), render(r.Decision.Possible, false)
	for _, b := range s.Books {
		if referenced[b.Name] {
			r.Books = append(r.Books, cloud.RenderBook(b))
		}
	}
}

func (o *options) designCloud(cmd *cobra.Command, s cloud.Snapshot, r *cloudAccessReport, out string) error {
	change, err := cloud.DesignContext(cmd.Context(), s, r.Intent)
	if cmd.Context().Err() != nil {
		return cmd.Context().Err()
	}
	if err == nil {
		return o.renderCloudChange(cmd, s, r, out, change)
	}
	r.Review = err.Error()
	return nil
}

func (o *options) renderCloudChange(cmd *cobra.Command, s cloud.Snapshot, r *cloudAccessReport, out string, change cloud.Script) error {
	_, reverse, err := cloud.Simulate(s, change)
	if err != nil {
		return err
	}
	if r.Forward, err = cloud.RenderScript(change); err != nil {
		return err
	}
	if r.Rollback, err = cloud.RenderScript(reverse); err != nil {
		return err
	}
	if out == "" {
		return nil
	}
	if err := o.bindJournal(cmd); err != nil {
		return err
	}
	order, err := workflow.SealCloud(cmd.Context(), o.changeJournal(cmd), s, r.Intent, change)
	if err != nil {
		return err
	}
	if err := o.indexChange(cmd, "", o.changeJournal(cmd), order.Digest, "", ""); err != nil {
		return err
	}
	if err := disk.PrepareDir(out); err != nil {
		return err
	}
	base := filepath.Join(out, order.Digest)
	for _, f := range []struct{ ext, body string }{{".fw", order.Forward}, {".rollback.fw", order.Rollback}} {
		if err := writeCloudFile(cmd.Context(), base+f.ext, []byte(f.body)); err != nil {
			return err
		}
	}
	r.Artifact = base + ".cloudplan"
	if err := writeCloudJSON(cmd.Context(), r.Artifact, order); err != nil {
		return err
	}
	o.printReviewCommand(cmd, "change", "--show", r.Artifact)
	return nil
}

func (o *options) printCloudSearchAccess(cmd *cobra.Command, r cloudAccessReport, view reportView) error {
	if r.Flows == nil {
		return o.printCloudAccess(cmd, r)
	}
	if o.json {
		return writeJSON(cmd, r)
	}
	p := &printer{w: cmd.OutOrStdout()}
	o.printCloudConclusion(p, r, view)
	o.printCloudTime(p, r.EvaluatedAt)
	r.Flows.print(p, view)
	o.printCloudTable(p, r, &view)
	return p.err
}

func (o *options) printCloudAccess(cmd *cobra.Command, r cloudAccessReport) error {
	if o.json {
		return writeJSON(cmd, r)
	}
	p := &printer{w: cmd.OutOrStdout()}
	// Block and cloud verification retain their evidence-first rendering.
	title := map[string]string{"allowed": "已放通", "denied": "已拒绝", "indeterminate": "需确认", "partial": "部分命中"}[r.Decision.Verdict]
	p.f("访问判定　%s → %s　%s　%s\n", r.Intent.Source, r.Intent.Destination, r.Intent.Service, title)
	o.printCloudTable(p, r, nil)
	return p.err
}

func (o *options) printCloudConclusion(p *printer, r cloudAccessReport, view reportView) {
	title := "当前访问：" + cloudVerdict(r.Decision.Verdict)
	if !view.access {
		title = r.disposition() + "。当前访问：" + cloudVerdict(r.Decision.Verdict)
	}
	o.cloudHeading(p, "结论", title)
	if view.access && r.Decision.Verdict == "indeterminate" {
		p.f("需复核防护范围或匹配条件。\n")
	}
	if view.access && r.Target.Boundary != "internet" {
		p.f("判定范围为所选云边界的策略，实际转发路径需另行核实。\n")
	}
	if r.Intent.RequireExplicit && r.Decision.Default && view.access {
		p.f("申请要求由显式策略覆盖，当前部分或全部流量由缺省动作决定。\n")
	}
}

func (r *cloudAccessReport) changeRequired() bool {
	want := "allowed"
	if r.Intent.Action == "drop" {
		want = "denied"
	}
	return r.Decision.Verdict != want || r.Intent.RequireExplicit && r.Decision.Default
}

func (r *cloudAccessReport) exit() error {
	switch {
	case r.Review != "" || r.Decision.Verdict == "indeterminate":
		return errUndecided
	case r.changeRequired():
		return errFindings
	default:
		return nil
	}
}

func (r *cloudAccessReport) disposition() string {
	switch {
	case r.Review != "" || r.Decision.Verdict == "indeterminate":
		return "需确认"
	case r.Forward != "":
		return "需调整策略（方案已验证）"
	default:
		return "无需变更"
	}
}

func (o *options) printCloudTable(p *printer, r cloudAccessReport, view *reportView) {
	if view == nil || !view.access || view.detail {
		p.f("策略表　%s（账号 %s，%s，%s，IPv%s）\n", r.Target.ID, r.Target.AccountID, r.Target.Region, cloudBoundary(r.Target), r.Target.IPVersion)
	}
	if r.Decision.Default && r.Decision.Reason == "" {
		p.f("匹配依据　请求含未命中显式策略的流量，按边界默认动作评估\n")
	}
	if r.Intent.RequireExplicit && r.Decision.Default {
		p.f("申请要求　须由显式策略覆盖本次流量\n")
	}
	if r.Decision.Reason != "" {
		p.f("判定依据　%s\n", r.Decision.Reason)
	}
	for _, b := range r.Books {
		o.cloudBlock(p, "引用对象", b)
	}
	for i, x := range r.Rules {
		const title = "命中策略 · Firemon 云策略脚本"
		if view == nil {
			o.cloudBlock(p, title, x)
			continue
		}
		view.nativeHeading(p, "  ", title)
		o.printCloudMatchTraffic(p, *view, r.MatchedTraffic[i])
		view.nativeLines(p, "  ", strings.Split(x, "\n"))
	}
	for _, rule := range r.Possible {
		o.cloudBlock(p, "候选策略 · 匹配条件待核实", rule)
	}
	if r.Forward != "" {
		block := o.cloudBlock
		if view != nil {
			block = o.cloudNativeScript
		}
		block(p, "拟议变更 · 已通过配置模拟", r.Forward)
		block(p, "回退脚本 · 按执行回执绑定云端 UUID", r.Rollback)
	}
	if r.Review != "" {
		p.f("\n方案待复核　%s\n", r.Review)
	}
	if r.Artifact != "" {
		p.f("\n审批文件　%s\n", r.Artifact)
	}
	if r.Evidence != nil {
		p.f("\n观测时间　%s　配置指纹　%s\n", r.Evidence.ObservedAt, r.Baseline)
		for _, rule := range r.Evidence.Rules {
			if (slices.Contains(r.Decision.Matches, rule.UUID) || slices.Contains(r.Decision.Possible, rule.UUID)) && len(rule.Raw) > 0 {
				o.cloudBlock(p, "官方 API 策略记录", string(rule.Raw))
			}
		}
	}
}

func (o *options) printCloudTime(p *printer, at time.Time) {
	if !at.IsZero() {
		o.cloudHeading(p, "查询时刻", at.Format(time.RFC3339))
	}
}

func (o *options) cloudNativeScript(p *printer, title, body string) {
	if o.format == formatMarkdown {
		p.f("\n**%s**\n\n~~~~\n%s~~~~\n", title, body)
		return
	}
	p.commandBlock("  ", title, strings.Split(strings.TrimSuffix(body, "\n"), "\n"))
}

func (o *options) cloudHeading(p *printer, title, value string) {
	if o.format == formatMarkdown {
		p.f("**%s**　%s\n\n", title, mdText(value))
		return
	}
	p.f("%s：%s\n", title, value)
}

func (o *options) cloudBlock(p *printer, title, body string) {
	if o.format == formatMarkdown {
		p.f("\n**%s**\n\n~~~~\n%s\n~~~~\n", title, strings.TrimSpace(body))
		return
	}
	p.commandBlock("  ", title, strings.Split(strings.TrimRight(body, "\n"), "\n"))
}

func cloudBoundary(t cloud.Target) string {
	switch t.Boundary {
	case "internet":
		if t.Direction == "in" {
			return "互联网入站"
		}
		return "互联网出站"
	case "vpc":
		return "VPC 边界 " + t.ResourceID
	default:
		return "NAT 出站 " + t.ResourceID
	}
}
