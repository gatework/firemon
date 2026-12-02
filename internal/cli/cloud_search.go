package cli

import (
	"cmp"
	"context"
	"errors"

	"github.com/gatework/firemon"

	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/store/disk"

	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/internal/workflow"
	cloud "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

type cloudAccessReport struct {
	Target   cloud.Target    `json:"target"`
	Intent   cloud.Intent    `json:"intent"`
	Decision cloud.Decision  `json:"decision"`
	Baseline string          `json:"baseline"`
	Rules    []string        `json:"matched_policies,omitempty"`
	Possible []string        `json:"possible_policies,omitempty"`
	Books    []string        `json:"referenced_books,omitempty"`
	Forward  string          `json:"forward,omitempty"`
	Rollback string          `json:"rollback,omitempty"`
	Artifact string          `json:"artifact,omitempty"`
	Review   string          `json:"review,omitempty"`
	Evidence *cloud.Snapshot `json:"evidence,omitempty"`
}

func (o *options) cloudAccess(cmd *cobra.Command) error {
	if err := cloudFlags(cmd, "src", "dst", "service", "name", "description", "plan-out", "no-design", "verbose", "require-explicit", "strict", "journal"); err != nil {
		return err
	}
	src, dst, svc := stringFlag(cmd, "src"), stringFlag(cmd, "dst"), stringFlag(cmd, "service")
	action := "accept"
	if cmd.Name() == "block" {
		if src == "" && dst == "" {
			return &usageError{errors.New("请指定要封堵的源或目的地址")}
		}
		src, dst, svc, action = cmp.Or(src, "any"), cmp.Or(dst, "any"), cmp.Or(svc, "any"), "drop"
	}
	in, err := intake.Parse(src, dst, svc, intake.Options{})
	if err != nil {
		return &usageError{err}
	}
	if len(in.DstDomains)+len(in.Applications) > 0 {
		return &usageError{errors.New("此云策略表查询需要可核对的源、目的 IP 和协议端口")}
	}
	explicit, _ := cmd.Flags().GetBool("require-explicit")
	intent := cloud.Intent{Source: in.Src.String(), Destination: in.Dst.String(), Service: in.Service.String(), Action: action, Description: cmp.Or(stringFlag(cmd, "description"), stringFlag(cmd, "name")), RequireExplicit: explicit || action == "drop"}
	noDesign, _ := cmd.Flags().GetBool("no-design")
	out := stringFlag(cmd, "plan-out")
	if noDesign && (out != "" || intent.Description != "") {
		return &usageError{errors.New("--no-design 与方案导出或新策略描述冲突")}
	}
	s, err := o.cloudRead(cmd)
	if err != nil {
		return err
	}
	v, _ := cmd.Flags().GetCount("verbose")
	r, err := o.cloudAssess(cmd.Context(), s, intent, v)
	if err != nil {
		return err
	}
	needed := r.Decision.Verdict != "allowed"
	if action == "drop" {
		needed = r.Decision.Verdict != "denied"
	}
	needed = needed || intent.RequireExplicit && r.Decision.Default
	var disposition error
	switch {
	case r.Decision.Verdict == "indeterminate":
		disposition = errUndecided
	case needed && !noDesign:
		err = o.designCloud(cmd, s, &r, out)
		if err != nil {
			return err
		}
		disposition = errNotAllowed
		if r.Review != "" {
			disposition = errUndecided
		}
	case needed:
		disposition = errNotAllowed
	}
	if err := o.printCloudAccess(cmd, r); err != nil {
		return err
	}
	return disposition
}

func (o *options) cloudAssess(ctx context.Context, s cloud.Snapshot, i cloud.Intent, verbosity int) (cloudAccessReport, error) {
	r := cloudAccessReport{Target: s.Target, Intent: i}
	var err error
	if r.Decision, err = cloud.QueryWith(s, i, func() (*firemon.Firewall, error) {
		cfg, err := o.cloudConfig(ctx, s)
		if err != nil {
			return nil, err
		}
		return firemon.Compile(cfg)
	}); err != nil {
		return r, err
	}
	if r.Baseline, err = s.Fingerprint(); err != nil {
		return r, err
	}
	rules := make(map[string]*cloud.Rule, len(s.Rules))
	for i := range s.Rules {
		rules[s.Rules[i].UUID] = &s.Rules[i]
	}
	referenced := map[string]bool{}
	render := func(ids []string) []string {
		var blocks []string
		for _, id := range ids {
			rule := rules[id]
			if rule == nil {
				continue
			}
			blocks = append(blocks, cloud.RenderRule(*rule))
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
	r.Rules, r.Possible = render(r.Decision.Matches), render(r.Decision.Possible)
	if verbosity > 0 {
		for _, b := range s.Books {
			if referenced[b.Name] {
				r.Books = append(r.Books, cloud.RenderBook(b))
			}
		}
	}
	if verbosity >= 2 {
		r.Evidence = &s
	}
	return r, nil
}

func (o *options) designCloud(cmd *cobra.Command, s cloud.Snapshot, r *cloudAccessReport, out string) error {
	change, err := cloud.Design(s, r.Intent)
	if err == nil {
		err = cloud.Verify(s, change, r.Intent)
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
	order, err := workflow.SealCloud(cmd.Context(), o.cloudJournal(cmd), s, r.Intent, change)
	if err != nil {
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
	return writeCloudJSON(cmd.Context(), r.Artifact, order)
}

func (o *options) printCloudAccess(cmd *cobra.Command, r cloudAccessReport) error {
	if o.json {
		return writeJSON(cmd, r)
	}
	p := &printer{w: cmd.OutOrStdout()}
	title := map[string]string{"allowed": "已放通", "denied": "已拒绝", "indeterminate": "需确认", "partial": "部分命中"}[r.Decision.Verdict]
	p.f("访问判定　%s → %s　%s　%s\n", r.Intent.Source, r.Intent.Destination, r.Intent.Service, title)
	p.f("策略表　%s（账号 %s，%s，%s，IPv%s）\n", r.Target.ID, r.Target.AccountID, r.Target.Region, cloudBoundary(r.Target), r.Target.IPVersion)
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
	for _, x := range r.Rules {
		o.cloudBlock(p, "命中策略 · Firemon 云策略脚本", x)
	}
	for _, rule := range r.Possible {
		o.cloudBlock(p, "候选策略 · 匹配条件待核实", rule)
	}
	if r.Forward != "" {
		o.cloudBlock(p, "拟议变更 · 已通过配置模拟", r.Forward)
		o.cloudBlock(p, "回退脚本 · 按执行回执绑定云端 UUID", r.Rollback)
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
	return p.err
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
