package cli

import (
	"cmp"
	"errors"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/report"
)

func newBlockCmd(o *options) *cobra.Command {
	var src, dst, service, name, description, planOut string
	var noLog bool
	var verbosity int
	cmd := &cobra.Command{
		Use:   "block [--src 源] [--dst 目的] [--service 服务]",
		Short: "核查指定流量是否已被显式拒绝，并设计封堵策略",
		Long: "指定威胁来源（--src）或受保护目的地址（--dst），可用 --service 限定服务。\n" +
			"对每台独立设备或每个 HA 集群，核查所有安全区域对的显式拒绝策略。仅由默认动作拒绝时，仍设计显式封堵。\n" +
			"已显式封堵时显示命中拒绝策略的配置原文。需要新增时，列出目标设备、插入位置、变更命令和回退命令。插在已有策略之前时，可同时核对该策略原文。用 --plan-out 导出方案供 change --show 审阅。\n" +
			"退出码 0 表示已全部封堵，3 表示已有待执行方案，4 表示至少一项需复核。",
		Example: "  firemon block --dst 203.0.113.66\n" +
			"  firemon block --environment lab --select id=edge-a --offline --src 198.51.100.7 --service tcp/445 --plan-out plans",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 0 {
				return &usageError{errors.New("不接受位置参数：请用 --src、--dst、--service")}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.cloudInput() {
				return o.cloudAccess(cmd)
			}
			if src == "" && dst == "" {
				return &usageError{errors.New("需要 --src 或 --dst 指定要封堵的地址")}
			}
			return o.block(cmd, blockRequest{src: cmp.Or(src, "any"), dst: cmp.Or(dst, "any"), service: cmp.Or(service, "any"),
				name: name, description: description, noLog: noLog, planOut: planOut, verbosity: verbosity})
		},
	}
	f := cmd.Flags()
	f.StringVar(&src, "src", "", "要封堵的源地址（省略为任意）")
	f.StringVar(&dst, "dst", "", "要封堵的目的地址（省略为任意）")
	f.StringVar(&service, "service", "", "要封堵的服务，例如 445、tcp/3389（省略为全部）")
	f.StringVar(&planOut, "plan-out", "", "方案目录。每个已评估且需变更的设备导出一份，HA 集群仅导出本次评估成员的方案")
	f.CountVarP(&verbosity, "verbose", "v", "显示配置依据，展开策略引用的对象、组成员和策略字段，补充输入解析说明")
	f.StringVar(&name, "name", "", "封堵策略名称，例如工单号（默认 B-日期-序号，如 B-20261118-001）")
	f.StringVar(&description, "description", "", "封堵策略描述（默认 名称-By-Firemon）")
	f.BoolVar(&noLog, "no-log", false, "封堵策略不记录日志（默认记录拒绝和会话结束）")
	return cmd
}

type blockRequest struct {
	src, dst, service, name, description, planOut string
	noLog                                         bool
	verbosity                                     int
}

// blockResult is the JSON form of one firewall's block.
type blockResult struct {
	Disposition  string               `json:"disposition"`
	ReviewReason string               `json:"review_reason,omitempty"`
	Artifact     string               `json:"artifact,omitempty"`
	Cluster      string               `json:"cluster"`
	Firewall     string               `json:"firewall"`
	Target       string               `json:"target"`
	Evidence     inventory.Evidence   `json:"evidence"`
	Members      []string             `json:"members"`
	BlockedBy    []string             `json:"blocked_by,omitempty"`
	BlockedRules []report.RuleDetail  `json:"blocked_rules,omitempty"`
	PlannedRules []report.PlannedRule `json:"planned_rules,omitempty"`
	Plan         *design.Plan         `json:"plan,omitempty"`
	Script       *design.Script       `json:"script,omitempty"`
}

func (o *options) block(cmd *cobra.Command, req blockRequest) error {
	inv, platforms, fws, err := o.checkFleet(cmd)
	if err != nil {
		return err
	}
	opts := intakeOptions(platforms, fws)
	in, err := intake.Parse(req.src, req.dst, req.service, opts)
	if err != nil {
		if !o.json {
			printNotes(&printer{w: cmd.OutOrStdout()}, in.Notes)
		}
		return &usageError{err}
	}
	intent := design.ForScope(in.Scope())
	intent.Name, intent.Description = req.name, req.description
	intent.NoLog, intent.LogSetting = req.noLog, o.logSetting
	clusters := inv.Clusters()
	out := make([]blockResult, 0, len(clusters))
	var pending, undecided int
	for _, cluster := range clusters {
		target := reviewTarget(inv, platforms, cluster)
		r, err := o.planBlock(cmd, intent, req.planOut, target)
		if err != nil {
			return err
		}
		switch r.Disposition {
		case "review":
			undecided++
		case "planned":
			pending++
		}
		out = append(out, r)
	}
	if o.json {
		if err := writeJSON(cmd, out); err != nil {
			return err
		}
	} else if err := printBlock(cmd, req, in.Notes, out, pending, undecided); err != nil {
		return err
	}
	switch {
	case undecided > 0:
		return errUndecided
	case pending > 0:
		return errNotAllowed
	default:
		return nil
	}
}

func (o *options) planBlock(cmd *cobra.Command, intent design.Intent, dir string, target fleetCluster) (blockResult, error) {
	r := blockResult{Cluster: target.Name, Target: target.Label()}
	for _, device := range target.Devices {
		r.Members = append(r.Members, device.Name)
		if device.Evaluated {
			r.Firewall = device.Name
			r.Evidence = device.Evidence
		}
	}
	planner := design.New(target.Firewall, design.Options{Now: o.deps.Now, Naming: target.Platform.Naming, Capabilities: target.Platform.Capabilities})
	bp, err := planner.PlanBlockContext(cmd.Context(), intent)
	if err != nil {
		return r, err
	}
	r.Plan, r.BlockedBy = bp.Plan, bp.BlockedBy
	r.BlockedRules = report.RuleDefinitions(target.Firewall, bp.BlockedBy)
	switch {
	case !bp.Verified:
		r.Disposition = "review"
		reasons := make([]string, 0, len(bp.Unknown))
		for _, why := range bp.Unknown {
			reasons = append(reasons, planNote(why))
		}
		r.ReviewReason = cmp.Or(planNote(bp.VerifyError), strings.Join(reasons, "、"), "封堵范围尚未通过验证")
	case len(bp.Changes) == 0:
		r.Disposition = "blocked"
	default:
		script, err := target.Platform.Render(bp.Plan)
		if errors.Is(err, bootstrap.ErrChangeVirtualSystem) {
			r.Disposition, r.ReviewReason = "review", localizeError(err)
			return r, nil
		}
		if err != nil {
			return r, err
		}
		r.Disposition, r.Script = "planned", &script
		r.PlannedRules = report.PlannedRules(target.Firewall, bp.Plan)
		r.Artifact, err = o.exportPlan(cmd, dir, target, bp.Plan)
		if err != nil {
			return r, err
		}
	}
	return r, nil
}

func printBlock(cmd *cobra.Command, req blockRequest, notes []intake.Note, out []blockResult, pending, undecided int) error {
	p := &printer{w: cmd.OutOrStdout()}
	members := 0
	for _, r := range out {
		members += len(r.Members)
	}
	p.f("封堵范围：%s → %s，服务 %s\n", req.src, req.dst, req.service)
	p.f("结论：物理成员 %d 台，评估对象 %d 个。已显式封堵 %d，待执行 %d，需复核 %d。\n", members, len(out), len(out)-pending-undecided, pending, undecided)
	if req.verbosity > 0 {
		printNotes(p, notes)
	}
	for _, r := range out {
		view := reportView{detail: req.verbosity > 0}
		if view.detail {
			view.objects = newRuleObjectSet(r.Plan)
		}
		p.f("\n目标设备 %s", r.Target)
		if r.Cluster != r.Firewall || len(r.Members) > 1 {
			p.f("（HA 集群 %s）", r.Cluster)
		}
		p.f("：%s\n", r.summary())
		if view.detail {
			p.f("  配置依据：%s\n", configurationEvidence(r.Evidence))
		}
		switch r.Disposition {
		case "blocked":
			for _, rule := range r.BlockedRules {
				printCurrentRule(p, "命中拒绝策略", rule, view)
			}
		case "planned":
			if r.Artifact != "" {
				p.f("  方案文件 %s\n", r.Artifact)
			}
			view.printBlockAnchors(p, r.PlannedRules)
			for i, rule := range r.PlannedRules {
				view.printPlannedRule(p, i+1, rule)
			}
			printNativeScript(p, *r.Script)
		}
	}
	return p.err
}

func (r blockResult) summary() string {
	switch r.Disposition {
	case "blocked":
		return "已显式封堵"
	case "planned":
		return "需新增封堵策略，已验证各区域间的封堵范围"
	default:
		return "需复核，" + r.ReviewReason
	}
}

// printBlockAnchors shows each insertion point once in its original device syntax.
func (v reportView) printBlockAnchors(p *printer, rules []report.PlannedRule) {
	seen := make(map[string]bool)
	for _, pr := range rules {
		anchor := pr.Anchor
		if anchor != nil && !seen[anchor.Rule] {
			printCurrentRule(p, "插入位置参照策略（原配置）", *anchor, v)
			seen[anchor.Rule] = true
		}
	}
}
