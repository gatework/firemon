package cli

import (
	"errors"
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/converge"
	"github.com/gatework/firemon/health"
	"github.com/gatework/firemon/inventory"
)

// healthFlags are the inputs of the health command.
type healthFlags struct {
	clusters  []string
	verbosity int
}

func newHealthCmd(o *options) *cobra.Command {
	var f healthFlags
	cmd := &cobra.Command{
		Use:   "health",
		Short: "评估策略健康分，定位优先处理的配置问题",
		Long: "从本地配置、具名快照或设备清单审查策略。按独立防火墙或 HA 集群评分，每个集群注明实际评估的物理成员。\n" +
			"汇总无效策略、过宽放通、日志缺失、闲置对象和解析问题，并给出沿用本次配置来源的处理命令。用 -v 查看各项扣分的占比和权重。",
		Example: "  firemon health --environment lab --select id=edge-a --offline -v\n  firemon health --environment lab --snapshot ID --topology fleet.yml --format markdown",
		Args:    usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.file == "" && o.fixedSet == nil && o.profile == nil {
				return &usageError{errors.New("请用 --device-config 指定单台配置文件、--environment 选择设备环境或 --snapshot 选择固定快照")}
			}
			return o.health(cmd, f)
		},
	}
	fl := cmd.Flags()
	fl.StringSliceVar(&f.clusters, "cluster", nil, "只评估这些集群")
	fl.CountVarP(&f.verbosity, "verbose", "v", "显示每台设备的扣分明细")
	return cmd
}

// healthResult identifies the member whose configuration supplied a target's score.
type healthResult struct {
	health.Device
	Label           string           `json:"device"`
	MemberCount     int              `json:"member_count"`
	EvaluatedMember inventory.Device `json:"evaluated_member"`
}

type healthPriority struct {
	health.Priority
	NextCommand string `json:"next_command"`
}

type healthSummary struct {
	PhysicalMembers  int `json:"physical_members"`
	EvaluatedTargets int `json:"evaluated_targets"`
	Rules            int `json:"rules"`
	Ineffective      int `json:"ineffective"`
	Safe             int `json:"safe"`
}

type healthReport struct {
	Summary    healthSummary    `json:"summary"`
	Devices    []healthResult   `json:"devices"`
	Priorities []healthPriority `json:"priorities"`
}

func (o *options) health(cmd *cobra.Command, f healthFlags) error {
	targets, err := o.reviewTargets(cmd, f.clusters)
	if err != nil {
		return err
	}
	report := healthReport{Devices: make([]healthResult, len(targets))}
	if err := eachParallel(cmd.Context(), len(targets), func(i int) error {
		t := targets[i]
		review, err := converge.AnalyzeContext(cmd.Context(), t.Firewall, converge.Options{Now: o.deps.Now})
		if err != nil {
			return err
		}
		counts := health.CountsOf(t.Firewall, review)
		members, _ := physicalMembers(t.Devices, nil)
		report.Devices[i] = healthResult{
			Device: health.Device{Cluster: t.Name, Counts: counts, Score: health.Assess(counts)},
			Label:  t.Label(), MemberCount: len(members), EvaluatedMember: t.Devices[0],
		}
		return nil
	}); err != nil {
		return err
	}
	var roster []inventory.Device
	devices := make([]health.Device, len(targets))
	for i, r := range report.Devices {
		roster = append(roster, targets[i].Devices...)
		devices[i] = r.Device
		report.Summary.Rules += r.Counts.Rules
		report.Summary.Ineffective += r.Counts.Ineffective
		report.Summary.Safe += r.Counts.Safe
	}
	members, _ := physicalMembers(roster, nil)
	report.Summary.PhysicalMembers = len(members)
	report.Summary.EvaluatedTargets = len(targets)
	for _, pr := range health.Priorities(devices, 5) {
		evaluated := resultOf(report.Devices, pr.Cluster).EvaluatedMember
		report.Priorities = append(report.Priorities, healthPriority{Priority: pr, NextCommand: o.healthCommand(pr, evaluated)})
	}
	if o.format == formatJSON {
		return o.writeReadResult(cmd, report)
	}
	p := &printer{w: cmd.OutOrStdout()}
	printHealth(p, report, o.format == formatMarkdown, f.verbosity > 0)
	return p.err
}

// healthHeader names the columns of the health table.
var healthHeader = []string{"评估对象", "评估成员", "物理成员", "策略", "不生效", "过宽放通", "未开日志", "未用对象", "可合并", "解析问题", "可纳入清理", "健康分"}

func healthRow(r healthResult) []string {
	c := r.Counts
	return []string{r.Cluster, r.Label, itoa(r.MemberCount), itoa(c.Rules), itoa(c.Ineffective), itoa(c.Broad), itoa(c.NoLog), itoa(c.Unused + c.Empty),
		itoa(c.Mergeable), itoa(c.Unreadable), itoa(c.Safe), itoa(r.Score.Value)}
}

func printHealth(p *printer, report healthReport, markdown, verbose bool) {
	summary := report.Summary
	p.f("策略健康：物理成员 %d 台，评估对象 %d 个，策略 %d 条，其中 %d 条不会生效；可纳入清理方案验证 %d 项\n\n",
		summary.PhysicalMembers, summary.EvaluatedTargets, summary.Rules, summary.Ineffective, summary.Safe)
	results, priorities := report.Devices, report.Priorities
	if markdown {
		p.f("| %s |\n|%s\n", strings.Join(healthHeader, " | "), strings.Repeat("---|", len(healthHeader)))
		for _, r := range results {
			p.f("| %s |\n", strings.Join(healthRow(r), " | "))
		}
	} else {
		rows := [][]string{healthHeader}
		for _, r := range results {
			rows = append(rows, healthRow(r))
		}
		columns(p, "", rows)
	}
	if len(priorities) > 0 {
		p.f("\n优先处理：\n")
		for i, pr := range priorities {
			r := resultOf(results, pr.Cluster)
			if markdown {
				p.f("%d. %s（健康分 %d）：%s\n\n       %s\n\n", i+1, r.Label, pr.Score, priorityText(pr.Priority, r.Counts), pr.NextCommand)
			} else {
				p.f("  %d. %s（健康分 %d）：%s\n     → %s\n", i+1, r.Label, pr.Score, priorityText(pr.Priority, r.Counts), pr.NextCommand)
			}
		}
	}
	if verbose {
		p.f("\n扣分明细（健康分 = 100 − 各项占比 × 权重）：\n")
		for _, r := range results {
			parts := make([]string, 0, len(r.Score.Deductions))
			for _, d := range r.Score.Deductions {
				if d.Points > 0 {
					parts = append(parts, fmt.Sprintf("%s %.0f%%×%d=%.1f", text(factorText, d.Factor, d.Factor), d.Ratio*100, d.Weight, d.Points))
				}
			}
			p.f("  %s %d：%s\n", r.Label, r.Score.Value, orDash(strings.Join(parts, "，")))
		}
	} else {
		p.f("\n（-v 查看扣分明细；--format json 输出全部计数）\n")
	}
}

var factorText = map[string]string{
	health.FactorIneffective: "不生效策略", health.FactorBroad: "过宽放通", health.FactorNoLog: "未开日志",
	health.FactorUnused: "未用对象", health.FactorUnreadable: "无法解析或判定",
}

func resultOf(results []healthResult, cluster string) healthResult {
	for _, r := range results {
		if r.Cluster == cluster {
			return r
		}
	}
	return healthResult{Label: cluster}
}

// priorityText says what costs a firewall most, with the numbers.
func priorityText(pr health.Priority, c health.Counts) string {
	switch pr.Worst.Factor {
	case health.FactorIneffective:
		return fmt.Sprintf("%d 条策略不会生效（冗余 %d、被覆盖 %d、禁用 %d、过期 %d、不完整 %d、永不匹配 %d），占 %.0f%%", c.Ineffective, c.Redundant, c.Shadowed, c.Disabled, c.Expired, c.Incomplete, c.NeverMatch, pr.Worst.Ratio*100)
	case health.FactorBroad:
		return fmt.Sprintf("%d 条放通过宽，占放通策略 %.0f%%", c.Broad, pr.Worst.Ratio*100)
	case health.FactorNoLog:
		return fmt.Sprintf("%d 条放通未开日志，占放通策略 %.0f%%", c.NoLog, pr.Worst.Ratio*100)
	case health.FactorUnused:
		return fmt.Sprintf("%d 个对象未使用或为空，占全部对象 %.0f%%", c.Unused+c.Empty, pr.Worst.Ratio*100)
	default:
		return fmt.Sprintf("%d 处配置无法解析或判定", c.Unreadable)
	}
}

func quoteArgument(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

// healthCommand keeps the inputs that determine the review. Parse accepts one
// configuration, so select the evaluated member's actual file or saved snapshot.
func (o *options) healthCommand(pr health.Priority, member inventory.Device) string {
	command := "converge"
	if pr.Worst.Factor == health.FactorUnreadable {
		command = "parse"
	}
	args := []string{"firemon", command}
	if pr.Worst.Factor == health.FactorIneffective || pr.Worst.Factor == health.FactorUnused {
		args = append(args, "plan")
	}
	args = o.reviewSourceArgs(args, command == "parse", pr.Cluster, member)
	switch pr.Worst.Factor {
	case health.FactorIneffective, health.FactorUnused:
		args = append(args, "--out", "./cleanup")
	case health.FactorBroad, health.FactorNoLog:
		args = append(args, "-v")
	}
	return strings.Join(args, " ")
}

// reviewSourceArgs pins the reviewed member or HA scope for a follow-up command.
func (o *options) reviewSourceArgs(args []string, memberOnly bool, cluster string, member inventory.Device) []string {
	add := func(flag, value string) {
		if value != "" {
			args = append(args, flag, quoteArgument(value))
		}
	}
	if o.noSettings {
		args = append(args, "--no-settings")
	} else {
		add("--settings", o.settings)
	}
	if o.timezoneExplicit || !o.timezoneDefault && member.Evidence.Snapshot == "" {
		add("--timezone", o.timezone)
	}
	add("--predefined-service", o.book)
	if o.hitsDirectory != "" {
		add("--hits-dir", o.hitsDirectory)
	}
	environment := o.read.Environment
	if o.fixedSet != nil {
		environment = o.fixedSet.Manifest.Environment
	} else if o.profile != nil {
		environment = o.profile.Name
	}
	add("--environment", environment)
	if o.read.Offline {
		args = append(args, "--offline")
	} else if o.read.Live {
		args = append(args, "--live")
	}
	add("--snapshot", o.snapshotID)
	add("--device-config", o.file)
	add("--vendor", o.vendor)
	if !memberOnly {
		add("--topology", o.inventoryFile)
	}
	if memberOnly || o.single() {
		add("--host", member.Host)
	} else {
		for _, v := range o.read.Select {
			add("--select", v)
		}
		for _, v := range o.read.Exclude {
			add("--exclude", v)
		}
		// The cluster flag parses comma-separated fields after shell quoting.
		if strings.ContainsAny(cluster, ",\"\r\n") {
			cluster = `"` + strings.ReplaceAll(cluster, `"`, `""`) + `"`
		}
		add("--cluster", cluster)
	}
	return args
}
