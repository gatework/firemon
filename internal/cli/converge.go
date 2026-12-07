package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/converge"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/hits"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/inventory"
)

type convergeFlags struct {
	hitsFile     string
	minWindow    time.Duration
	plan         bool
	selection    []string
	clusters     []string
	out, planOut string
	verbosity    int
}

func newConvergeCmd(o *options) *cobra.Command {
	var f convergeFlags
	args := usageArgs(func(cmd *cobra.Command, args []string) error {
		if err := cobra.NoArgs(cmd, args); err != nil {
			return err
		}
		if cmd.Flags().Changed("finding") && len(f.selection) == 0 {
			return errors.New("--finding 需要至少一个发现编号")
		}
		if cmd.Flags().Changed("hits") && f.hitsFile == "" {
			return errors.New("--hits 需要计数文件路径")
		}
		if cmd.Flags().Changed("output") && f.out == "" || cmd.Flags().Changed("plan-out") && f.planOut == "" {
			return errors.New("--output 和 --plan-out 需要指定输出目录")
		}
		if f.minWindow < 0 {
			return errors.New("--min-window 不能为负数")
		}
		return nil
	})
	cmd := &cobra.Command{
		Use:   "converge",
		Short: "审查无效策略、闲置对象、可合并规则和策略风险",
		Long: "按设备顺序分析策略覆盖关系，检查重复或闲置的对象，并列出过宽放通、未记录日志等人工复核项。默认按防火墙汇总，-v 列出每项发现的编号与依据。\n" +
			"命中计数用于判断观察期内的使用情况。HA 集群需要逐个核对成员计数与配置，零命中策略列入人工复核。",
		Example: "  firemon audit --candidates --environment lab --snapshot ID --select id=edge-a -v\n  firemon audit --candidates --environment lab --snapshot ID --topology fleet.yml --cluster edge",
		Args:    args,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.cloudInput() {
				return o.cloudConverge(cmd)
			}
			return o.converge(cmd, f)
		},
	}
	fl := cmd.PersistentFlags()
	fl.StringVar(&f.hitsFile, "hits", "", "成员命中计数文件（JSON 或 CSV），按快照审查时默认取库中最新计数")
	fl.DurationVar(&f.minWindow, "min-window", converge.DefaultMinWindow, "将零命中策略列入人工复核所需的最短观察时长")
	fl.StringSliceVar(&f.clusters, "cluster", nil, "限定审查的 HA 集群或独立防火墙，多个名称以逗号分隔")
	fl.CountVarP(&f.verbosity, "verbose", "v", "逐项列出收敛发现的编号和判定依据")
	plan := &cobra.Command{
		Use: "plan", Short: "为可安全清理项生成并验证变更与回退方案",
		Long:    "在当前配置上验证清理前后的访问判定一致。默认处理所有可安全清理的发现，也可用 --finding 指定 audit --candidates -v 报告中的编号。默认按评估的物理成员列出将变更的策略、对象、设备命令和回退命令。可用 --output 保存两份脚本。",
		Example: "  firemon audit --plan --environment lab --snapshot ID --select id=edge-a --output ./cleanup\n  firemon audit --plan --environment lab --snapshot ID --select id=edge-a --plan-out ./plans",
		Args:    args,
		RunE: func(cmd *cobra.Command, _ []string) error {
			f.plan = true
			return o.converge(cmd, f)
		},
	}
	plan.Flags().StringSliceVar(&f.selection, "finding", nil, "选择本次清理的发现编号（逗号分隔，与 audit --candidates -v 对应）")
	plan.Flags().StringVar(&f.planOut, "plan-out", "", "将可执行的已验证方案按评估成员导出为 JSON，供 firemon change --show FILE 审阅")
	plan.Flags().SetNormalizeFunc(outputFlagName)
	plan.Flags().StringVarP(&f.out, "output", "o", "", "按评估成员写入清理与回退脚本的目录")
	cmd.SetFlagErrorFunc(func(c *cobra.Command, err error) error {
		if c == cmd {
			return &usageError{fmt.Errorf("%w（审查参数见 firemon audit --candidates --help，清理方案参数见 firemon audit --plan --help）", err)}
		}
		return &usageError{fmt.Errorf("%w（查看 %s --help）", err, c.CommandPath())}
	})
	cmd.AddCommand(plan)
	return cmd
}

// review is one firewall reviewed, with its cleanup when planned.
type review struct {
	converge.Report
	HitMembers   []string               `json:"expected_hit_members,omitempty"`
	HitsSince    time.Time              `json:"hits_since,omitzero"`
	Cluster      string                 `json:"cluster"`
	NextCommand  string                 `json:"next_command,omitempty"`
	ReviewReason string                 `json:"review_reason,omitempty"`
	CoverageGap  *inventory.CoverageGap `json:"coverage_gap,omitempty"`
	Devices      []inventory.Device     `json:"devices"`
	Expected     []inventory.Device     `json:"expected_members,omitempty"`
	Plan         *design.Plan           `json:"plan,omitempty"`
	Script       *design.Script         `json:"script,omitempty"`
	// Files are where the script and rollback were written.
	Files []string `json:"files,omitempty"`
	// PreviousExport retains scripts withdrawn while reviewing this member.
	PreviousExport string `json:"previous_export,omitempty"`
}

func (o *options) converge(cmd *cobra.Command, f convergeFlags) error {
	targets, err := o.reviewTargets(cmd, f.clusters)
	if err != nil {
		return err
	}
	reviews := make([]review, len(targets))
	at := o.deps.Now()
	counters, err := o.reviewCounters(cmd, f, targets, at)
	if err != nil {
		return err
	}
	// Share the available CPUs between cluster reviews and their rule proofs.
	workers := max(1, runtime.GOMAXPROCS(0)/max(1, len(targets)))
	if err := eachParallel(cmd.Context(), len(targets), func(i int) error {
		r, err := reviewOne(cmd.Context(), targets[i], counters[i], f, at, workers)
		reviews[i] = r
		return err
	}); err != nil {
		return err
	}
	if !f.plan {
		for i, r := range reviews {
			if len(r.Devices) > 0 && r.Devices[0].Evaluated && safeCount(r.Report) > 0 {
				reviews[i].NextCommand = o.cleanupCommand(cmd, r)
			}
		}
	}
	if f.planOut != "" {
		if err := o.exportCleanupPlans(cmd, f.planOut, targets, reviews); err != nil {
			return err
		}
	}
	if f.out != "" && f.plan {
		if err := writeCleanups(cmd.Context(), f.out, reviews); err != nil {
			return err
		}
	}
	for _, gap := range o.fleetReviewGaps {
		reviews = append(reviews, review{Cluster: gap.ClusterID, ReviewReason: cmp.Or(gap.Detail, gap.Reason), CoverageGap: &gap})
	}
	if err := o.writeReviews(cmd, reviews, f); err != nil {
		return err
	}
	for _, r := range reviews {
		if r.ReviewReason != "" || r.Plan != nil && !r.Plan.Verified {
			return errUndecided
		}
	}
	return nil
}

// exportCleanupPlans writes only the changes rendered for each target member.
func (o *options) exportCleanupPlans(cmd *cobra.Command, dir string, targets []fleetCluster, reviews []review) error {
	for i, t := range targets {
		if reviews[i].Script == nil {
			continue
		}
		path, err := o.exportPlan(cmd, dir, t, reviews[i].Plan)
		if err != nil {
			return err
		}
		if path != "" {
			reviews[i].Files = append(reviews[i].Files, path)
		}
	}
	return nil
}

func (o *options) writeReviews(cmd *cobra.Command, reviews []review, f convergeFlags) error {
	if o.json {
		return o.writeReadResult(cmd, reviews)
	}
	p := &printer{w: cmd.OutOrStdout()}
	var roster []inventory.Device
	for _, r := range reviews {
		roster = append(roster, r.Devices...)
	}
	members, _ := physicalMembers(roster, nil)
	p.f("策略收敛审查覆盖 %d 台物理成员，评估 %d 份配置\n", len(members), len(reviews))
	for _, r := range reviews {
		printReview(p, r, f)
	}
	return p.err
}

// reviewCounters attributes each counter collection to the appropriate
// inventory member before calculating the cluster's common window.
func (o *options) reviewCounters(cmd *cobra.Command, f convergeFlags, targets []fleetCluster, at time.Time) ([]*hits.Snapshot, error) {
	out := make([]*hits.Snapshot, len(targets))
	owners := counterOwners(targets)
	if f.hitsFile != "" {
		return o.reviewImportedCounters(cmd, f.hitsFile, targets, owners, at)
	}
	if o.fixedSet == nil && o.profile == nil {
		for i, t := range targets {
			if len(t.Devices) > 1 || (len(t.Devices) == 1 && t.Devices[0].HA) {
				out[i] = clusterCounters(t, at)
			}
		}
		return out, nil
	}
	for i, t := range targets {
		var snapshots []hits.Snapshot
		for j, d := range t.Devices {
			key := cmp.Or(d.Evidence.Snapshot, d.Name)
			s, err := filestore.ReadLatestHits(cmd.Context(), o.store, key, netconnector.PrivateFiles{})
			if errors.Is(err, filestore.ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			owner, found := owners[s.Firewall]
			// An archive recorded before any baseline was selected cannot be
			// bound retrospectively to a potentially reused rule ID.
			if found && owner == (hitOwner{cluster: i, member: j}) && s.Fingerprint != "" && matchesHitMember(s, t, d) {
				s.Firewall = d.Name
				snapshots = append(snapshots, s)
			}
		}
		out[i] = clusterCounters(t, at, snapshots...)
	}
	return out, nil
}

func (o *options) reviewImportedCounters(cmd *cobra.Command, path string, targets []fleetCluster, owners map[string]hitOwner, at time.Time) ([]*hits.Snapshot, error) {
	s, err := o.readHitFile("", path)
	if err != nil {
		return nil, err
	}
	// A cluster-specific follow-up can reuse the original fleet-wide file.
	// Counters for a known, unselected member contribute to no selected cluster.
	if _, selected := owners[s.Firewall]; !selected && len(targets) > 0 && targets[0].hitMembers[s.Firewall] != "" {
		fmt.Fprintf(cmd.ErrOrStderr(), "计数文件属于审查范围外的成员 %s，本次审查没有使用该文件中的计数\n", s.Firewall)
		out := make([]*hits.Snapshot, len(targets))
		for i, t := range targets {
			out[i] = clusterCounters(t, at)
		}
		return out, nil
	}
	return importedCounters(targets, owners, s, at)
}

// importedCounters accepts an unnamed file only for a single member. A
// named import must identify exactly one inventory member in the selection.
func importedCounters(targets []fleetCluster, owners map[string]hitOwner, snap hits.Snapshot, at time.Time) ([]*hits.Snapshot, error) {
	if snap.Firewall == "" {
		if len(targets) != 1 || len(targets[0].Devices) != 1 {
			return nil, &usageError{errors.New("多台设备的命中计数必须用 firewall 字段标明成员名称")}
		}
		snap.Firewall = targets[0].Devices[0].Name
	}
	owner, found := owners[snap.Firewall]
	if !found || owner.cluster < 0 {
		return nil, &usageError{fmt.Errorf("计数 %s 无法唯一对应本次审查的设备成员", snap.Firewall)}
	}
	t := targets[owner.cluster]
	member := t.Devices[owner.member]
	fw := cmp.Or(t.members[member.Name], t.Firewall)
	if snap.VirtualSystem != nil && fw != nil && !snap.MatchesVirtualSystem(fw.VirtualSystem()) {
		return nil, &usageError{fmt.Errorf("成员 %s 的计数属于虚拟系统 %s，审查配置使用 %s", member.Name, cmp.Or(*snap.VirtualSystem, "（默认）"), cmp.Or(fw.VirtualSystem(), "（默认）"))}
	}
	if !matchesHitMember(snap, t, member) {
		return nil, &usageError{fmt.Errorf("成员 %s 的计数与审查配置的设备地址、厂商或指纹不符", member.Name)}
	}
	out := make([]*hits.Snapshot, len(targets))
	snap.Firewall = member.Name
	for i, t := range targets {
		if i == owner.cluster {
			out[i] = clusterCounters(t, at, snap)
		} else {
			out[i] = clusterCounters(t, at)
		}
	}
	return out, nil
}

func matchesHitMember(s hits.Snapshot, t fleetCluster, member inventory.Device) bool {
	_, err := filestore.BindHost(member.Host, s.Host)
	fw := cmp.Or(t.members[member.Name], t.Firewall)
	return err == nil && fw != nil && s.MatchesVirtualSystem(fw.VirtualSystem()) && s.MatchesConfig(t.Platform.Vendor, member.Evidence.Fingerprint)
}

func clusterCounters(t fleetCluster, at time.Time, snaps ...hits.Snapshot) *hits.Snapshot {
	observed := make(map[string]string, len(snaps))
	for _, s := range snaps {
		observed[s.Firewall] = s.Host
	}
	members, aliases := physicalMembers(t.Devices, observed)
	for i, s := range snaps {
		if member := t.members[s.Firewall]; member != nil {
			snaps[i].Counters = s.CountersFor(member, t.Firewall)
		}
		snaps[i].Firewall = aliases[s.Firewall]
	}
	merged := hits.MergeAt(at, t.Name, members, snaps...)
	if len(t.expected) > 0 || len(members) == 1 && (len(t.Devices) > 1 || t.Devices[0].HA) {
		merged.RosterIncomplete = true
	}
	return &merged
}

type hitOwner struct {
	cluster int
	member  int
}

// counterOwners accepts a physical member name or its inventory snapshot
// alias. A label shared anywhere in the inventory remains ambiguous.
func counterOwners(targets []fleetCluster) map[string]hitOwner {
	owners := make(map[string]hitOwner)
	for i, t := range targets {
		for j, d := range t.Devices {
			owner := hitOwner{cluster: i, member: j}
			for _, key := range []string{d.Name, d.Evidence.Snapshot} {
				if key == "" {
					continue
				}
				if t.hitMembers != nil && t.hitMembers[key] == "" {
					owners[key] = hitOwner{cluster: -1}
					continue
				}
				// The inventory already established a single physical
				// owner. Several aliases can select its same collection.
				if _, exists := owners[key]; !exists {
					owners[key] = owner
				}
			}
		}
	}
	return owners
}

// reviewOne analyzes a firewall and, when asked, plans its cleanup.
func reviewOne(ctx context.Context, t fleetCluster, counters *hits.Snapshot, f convergeFlags, at time.Time, workers int) (review, error) {
	now := func() time.Time { return at }
	rep, err := converge.AnalyzeContext(ctx, t.Firewall, converge.Options{Now: now, Hits: counters, MinWindow: f.minWindow})
	if err != nil {
		return review{}, err
	}
	r := review{Cluster: t.Name, Devices: t.Devices, Expected: t.expected, Report: rep}
	if gaps := t.Firewall.EvaluationGaps(); len(gaps) > 0 {
		r.ReviewReason = gaps[0].Reason
		return r, nil
	}
	if counters != nil {
		r.HitMembers = counters.ExpectedMembers
		r.HitsSince = counters.Since
	}
	if !f.plan {
		return r, nil
	}
	if len(t.Devices) == 0 || !t.Devices[0].Evaluated {
		r.ReviewReason = missingActiveText
		return r, nil
	}
	plan, err := converge.PlanContext(ctx, t.Firewall, rep, converge.Selection{IDs: f.selection}, converge.PlanOptions{Now: now, Naming: t.Platform.Naming, Workers: workers})
	if err != nil {
		return r, &usageError{fmt.Errorf("%s：%w", t.Label(), err)}
	}
	r.Plan = plan
	if !plan.Ready() {
		return r, nil
	}
	script, err := t.Platform.Render(plan)
	if errors.Is(err, bootstrap.ErrChangeVirtualSystem) {
		r.ReviewReason = localizeError(err)
		return r, nil
	}
	if err != nil {
		return r, err
	}
	r.Script = &script
	return r, nil
}

func fileSafe(s string) string {
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune(`/\:*?"<>|() `, r) {
			return '_'
		}
		return r
	}, s)
}

func label(devices []inventory.Device, fallback string) string {
	if len(devices) > 0 {
		return devices[0].Label()
	}
	return fallback
}

// printReview writes one firewall: the summary, the findings with -v, and
// the cleanup when planned.
func printReview(p *printer, r review, f convergeFlags) {
	p.f("\n评估成员 %s", label(r.Devices, r.Cluster))
	if len(r.Devices) > 1 {
		peers := make([]string, 0, len(r.Devices)-1)
		for _, d := range r.Devices[1:] {
			peers = append(peers, d.Label())
		}
		p.f("，其他登记成员 %s", strings.Join(peers, "、"))
	}
	p.f("\n")
	printReviewSummary(p, r.Report)
	if len(r.HitMembers) > 0 {
		p.f("  命中分析应覆盖的物理成员 %s\n", strings.Join(r.HitMembers, "、"))
	}
	if !r.HitsTaken.IsZero() {
		p.f("  成员共同观察起点 %s，采集截止 %s；单条策略从最近复位后计数，零命中复核要求至少 %s\n",
			hitTime(r.HitsSince), hitTime(r.HitsTaken), cmp.Or(f.minWindow, converge.DefaultMinWindow))
	} else if f.verbosity > 0 || len(r.HitMembers) > 0 || f.hitsFile != "" {
		p.f("  缺少有效的采集时刻，无法确认零命中的观察时长\n")
	} else {
		p.f("  命中分析：无可用计数，仅评估配置\n")
	}
	if f.verbosity > 0 {
		printConverge(p, r.Report)
	}
	switch {
	case r.Plan != nil:
		printCleanupPlan(p, r)
	case r.NextCommand != "":
		p.f("  预览清理和回退命令\n    %s\n", r.NextCommand)
	}
}

// cleanupCommand preserves credentials, source and observation window while
// limiting the next review to the same physical member or HA cluster.
func (o *options) cleanupCommand(cmd *cobra.Command, r review) string {
	args := o.reviewSourceArgs([]string{"firemon", "audit", "--plan"}, false, r.Cluster, r.Devices[0])
	for _, name := range []string{"hits", "min-window", "env-file", "ssh-user", "port", "known-hosts", "command-timeout"} {
		if f := cmd.Flags().Lookup(name); f != nil && f.Changed {
			args = append(args, "--"+name, quoteArgument(f.Value.String()))
		}
	}
	return strings.Join(args, " ")
}

// printReviewSummary counts a review by what an operator does with it.
func printReviewSummary(p *printer, rep converge.Report) {
	if len(rep.Findings) == 0 {
		p.f("  本次配置审查未发现收敛项\n")
	}
	for _, tier := range []converge.Tier{converge.TierSafe, converge.TierReview} {
		var order []converge.Category
		counts := make(map[converge.Category]int)
		total := 0
		for _, finding := range rep.Findings {
			if finding.Tier != tier {
				continue
			}
			if counts[finding.Category] == 0 {
				order = append(order, finding.Category)
			}
			counts[finding.Category]++
			total++
		}
		if total > 0 {
			parts := make([]string, 0, len(order))
			for _, c := range order {
				parts = append(parts, shortCategory(c)+" "+itoa(counts[c]))
			}
			label := "需人工复核"
			if tier == converge.TierSafe {
				label = "可纳入清理方案验证"
			}
			p.f("  %s %d 项（%s）\n", label, total, strings.Join(parts, "、"))
		}
	}
	if len(rep.MissingHitMembers) > 0 {
		p.f("  缺少成员命中证据：%s\n", strings.Join(rep.MissingHitMembers, ", "))
	}
	if len(rep.FutureHitMembers) > 0 {
		p.f("  采集时刻晚于本次审查，已忽略该观测：%s\n", strings.Join(rep.FutureHitMembers, ", "))
	}
	if rep.HitRosterIncomplete {
		p.f("  HA 成员名册不完整，无法判定整个集群零命中\n")
	}
	if len(rep.Incomplete) > 0 {
		p.f("  覆盖分析未完成的策略：%s\n", strings.Join(rep.Incomplete, ","))
	}
}

func shortCategory(c converge.Category) string {
	return map[converge.Category]string{
		converge.CategoryRedundant: "冗余", converge.CategoryShadowed: "被覆盖", converge.CategoryDisabled: "禁用",
		converge.CategoryExpired: "过期", converge.CategoryIncomplete: "不完整", converge.CategoryNeverMatches: "永不匹配",
		converge.CategoryUnusedObject: "未用对象", converge.CategoryEmptyObject: "空对象", converge.CategoryDuplicateObject: "重复对象", converge.CategoryMergeable: "可合并策略组",
		converge.CategoryBroad: "过宽放通", converge.CategoryNoLog: "放通未开日志", converge.CategoryZeroHit: "零命中",
	}[c]
}

func safeCount(rep converge.Report) int {
	n := 0
	for _, f := range rep.Findings {
		if f.Tier == converge.TierSafe {
			n++
		}
	}
	return n
}

// printConverge lists the findings by category, each with its selector.
func printConverge(p *printer, rep converge.Report) {
	last := converge.CategoryUnset
	for _, f := range rep.Findings {
		if f.Category != last {
			last = f.Category
			p.f("\n  ■ %s（%d 项）\n", text(categoryText, f.Category, f.Category.String()), rep.Count(f.Category))
		}
		p.f("    %s  [%s｜%s｜%s]\n", findingText(f), text(tierText, f.Tier, f.Tier.String()), text(evidenceText, f.Evidence, f.Evidence.String()), f.ID)
	}
	p.f("\n")
}

func findingText(f converge.Finding) string {
	var parts []string
	if len(f.Objects) > 0 {
		names := make([]string, len(f.Objects))
		for i, o := range f.Objects {
			names[i] = text(objectKindText, o.Kind, o.Kind.String()) + " " + o.Name
		}
		parts = append(parts, strings.Join(names, "，"))
	}
	if f.Merge != nil {
		parts = append(parts, fmt.Sprintf("策略 %s 的%s并入策略 %s 后删除", strings.Join(f.Merge.Remove, ","), text(fieldText2, f.Merge.Field, f.Merge.Field.String()), f.Merge.Keep))
	} else if len(f.Rules) > 0 {
		parts = append(parts, "策略 "+strings.Join(f.Rules, ","))
	}
	if len(f.By) > 0 {
		parts = append(parts, "被策略 "+strings.Join(f.By, ",")+" 覆盖")
	}
	if len(f.Reasons) > 0 {
		rs := make([]string, len(f.Reasons))
		for i, r := range f.Reasons {
			rs[i] = text(convergeReasonText, r, r.String())
		}
		parts = append(parts, strings.Join(rs, "、"))
	}
	if f.Detail != "" {
		parts = append(parts, zhReason(f.Detail))
	}
	return strings.Join(parts, "；")
}

// printCleanupPlan shows device commands and rollback for a verified cleanup.
func printCleanupPlan(p *printer, r review) {
	plan := r.Plan
	if r.PreviousExport != "" {
		p.f("  上次导出的清理和回退文件已移至 %s\n", r.PreviousExport)
	}
	if r.ReviewReason != "" {
		p.f("  清理方案需复核：%s\n", r.ReviewReason)
		return
	}
	if !plan.Verified {
		// Never print commands that are not proven to keep every decision.
		p.f("  清理方案验证未通过：%s。不输出命令；请用 --finding 缩小范围后重试\n", cmp.Or(plan.VerifyError, "未验证"))
		return
	}
	if r.Script == nil || len(r.Script.Commands) == 0 {
		p.f("  本次没有可执行的清理变更\n")
		return
	}
	p.f("  清理方案：%d 项变更，已验证全部判定不变；命令 %d 行\n", len(plan.Changes), len(r.Script.Commands))
	for _, ch := range plan.Changes {
		p.f("    %s\n", changeText(ch))
	}
	for _, path := range r.Files {
		switch {
		case strings.HasSuffix(path, "-cleanup.txt"):
			p.f("  清理脚本 %s\n", path)
		case strings.HasSuffix(path, "-rollback.txt"):
			p.f("  回退脚本 %s\n", path)
		default:
			p.f("  审阅方案 %s\n", path)
		}
	}
	printNativeScript(p, *r.Script)
	p.f("\n  删除策略后可能产生新的未使用对象，下发后请再运行一次 converge\n")
}
