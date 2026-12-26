package cli

import (
	"cmp"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/inventory"
)

func newBlockCmd(o *options) *cobra.Command {
	var src, dst, service, name, description, planOut string
	var noLog bool
	var verbosity int
	cmd := &cobra.Command{
		Use:   "block [--src 源地址] [--dst 目的地址] [--service 服务]",
		Short: "核查显式拒绝策略并设计封堵方案",
		Long: "源、目的至少填一端。只填一端时，另一端匹配任意地址。省略 --service 时匹配全部服务。\n" +
			"逐台设备或 HA 集群核查显式拒绝策略。已封堵时显示命中策略，需要变更时显示插入位置、变更和回退命令。\n" +
			"退出码 0 表示已全部封堵，3 表示有待执行方案，4 表示需要复核。",
		Example: "  firemon block --dst 203.0.113.66\n" +
			"  firemon block --src 198.51.100.7 --dst 203.0.113.66 --service tcp/3306 --plan-out ./plans",
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 0 {
				return &usageError{errors.New("不接受位置参数：请用 --src、--dst、--service")}
			}
			if src == "" && dst == "" {
				return &usageError{errors.New("需要 --src 或 --dst 指定要封堵的地址")}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.cloudInput() {
				return o.cloudAccess(cmd)
			}

			return o.block(cmd, blockRequest{src: cmp.Or(src, "any"), dst: cmp.Or(dst, "any"), service: cmp.Or(service, "any"),
				name: name, description: description, noLog: noLog, planOut: planOut, verbosity: verbosity})
		},
	}
	f := cmd.Flags()
	bindFlowFlags(cmd, &src, &dst, &service)
	for _, name := range []string{"src", "dst"} {
		f.Lookup(name).Usage += "，省略为任意地址"
	}
	f.Lookup("service").Usage += "，省略为全部服务"
	f.StringVar(&planOut, "plan-out", "", "方案`目录`。每个已评估且需变更的设备导出一份，HA 集群仅导出本次评估成员的方案")
	f.CountVarP(&verbosity, "verbose", "v", "``显示配置依据，展开策略引用的对象、组成员和策略字段，补充输入解析说明")
	f.StringVar(&name, "name", "", "封堵策略`名称`，例如工单号（默认 B-日期-序号，如 B-20261118-001）")
	f.StringVar(&description, "description", "", "封堵策略`描述`（默认 名称-By-Firemon）")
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
	Disposition  string                 `json:"disposition"`
	ReviewReason string                 `json:"review_reason,omitempty"`
	CoverageGap  *inventory.CoverageGap `json:"coverage_gap,omitempty"`
	Artifact     string                 `json:"artifact,omitempty"`
	Cluster      string                 `json:"cluster"`
	Firewall     string                 `json:"firewall"`
	Target       string                 `json:"target"`
	Evidence     inventory.Evidence     `json:"evidence"`
	Members      []string               `json:"members"`
	BlockedBy    []string               `json:"blocked_by,omitempty"`
	BlockedRules []access.RuleDetail    `json:"blocked_rules,omitempty"`
	PlannedRules []access.PlannedRule   `json:"planned_rules,omitempty"`
	Plan         *design.Plan           `json:"plan,omitempty"`
	Script       *design.Script         `json:"script,omitempty"`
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
	scope, err := in.SingleScope()
	if err != nil {
		return &usageError{err}
	}
	intent := design.ForScope(scope)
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
	missing := blockCoverageGaps(inv)
	out = append(out, missing...)
	undecided += len(missing)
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
		return errFindings
	default:
		return nil
	}
}

func blockCoverageGaps(inv *inventory.Inventory) []blockResult {
	gaps := make(map[string]inventory.CoverageGap)
	for _, gap := range inv.CoverageGaps() {
		if inv.Firewall(gap.ClusterID) == nil && (gaps[gap.ClusterID].Reason == "" || gap.Reason == inventory.UnconfirmedHARole) {
			gaps[gap.ClusterID] = gap
		}
	}
	var out []blockResult
	for _, cluster := range slices.Sorted(maps.Keys(gaps)) {
		gap := gaps[cluster]
		out = append(out, blockResult{Cluster: cluster, Target: cmp.Or(cluster, "设备清单"), Members: inv.Members(cluster),
			Disposition: "review", ReviewReason: coverageGapText(gap), CoverageGap: &gap})
	}
	return out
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
	r.BlockedRules = access.RuleDefinitions(target.Firewall, bp.BlockedBy)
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
		r.PlannedRules = access.PlannedRules(target.Firewall, bp.Plan)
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
		if r.Firewall != "" && (r.Cluster != r.Firewall || len(r.Members) > 1) {
			p.f("（HA 集群 %s）", r.Cluster)
		}
		p.f("：%s\n", r.summary())
		if view.detail && r.Firewall != "" {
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
func (v reportView) printBlockAnchors(p *printer, rules []access.PlannedRule) {
	seen := make(map[string]bool)
	for _, pr := range rules {
		anchor := pr.Anchor
		if anchor != nil && !seen[anchor.RuleID] {
			printCurrentRule(p, "插入位置参照策略（原配置）", *anchor, v)
			seen[anchor.RuleID] = true
		}
	}
}
