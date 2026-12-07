package cli

import (
	"cmp"
	"errors"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/access"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func newUsageCmd(o *options) *cobra.Command {
	var addr string
	var withAny bool
	var verbosity int
	cmd := &cobra.Command{
		Use:     "usage --addr 地址",
		Short:   "核对服务器下线或改址涉及的地址对象和策略",
		Long:    "按配置中可解析的 IP 范围核对变更影响。列出相等、落在查询范围内或部分重叠的对象和策略，标明源端或目的端。较大网段默认汇总计数。-v 列出全部相关项，并在策略原文前展开引用对象。仅以域名定义的地址需要另行核对。",
		Example: "  firemon config --ip 172.16.0.10 --environment lab --select id=edge-a --offline\n  firemon config --ip 172.16.0.0/24 --environment lab --topology fleet.yml -v",
		Args:    usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if addr == "" {
				return &usageError{errors.New("请用 config --ip 指定需要核查影响的 IP、网段或范围")}
			}
			a, err := traffic.ParseAddressSet(addr)
			if err != nil {
				return &usageError{err}
			}
			targets, err := o.reviewTargets(cmd, nil)
			if err != nil {
				return err
			}
			uses := make([]addressUse, len(targets))
			if err := eachParallel(cmd.Context(), len(targets), func(i int) error {
				t := targets[i]
				uses[i] = addressUse{Device: t.Label(), Cluster: t.Name, Evaluated: t.Devices[0],
					Usage: query.New(t.Firewall, query.Options{Now: o.deps.Now}).Usage(a, withAny)}
				if verbosity > 0 {
					ids := make([]string, 0, len(uses[i].Rules))
					for _, ref := range uses[i].Rules {
						ids = append(ids, ref.Rule.ID())
					}
					uses[i].details = make(map[string]access.RuleDetail, len(ids))
					for _, d := range access.RuleDefinitions(t.Firewall, ids) {
						uses[i].details[d.RuleID] = d
					}
				}
				return nil
			}); err != nil {
				return err
			}
			if o.json {
				err = o.writeReadResult(cmd, usageJSON(uses, o.fleetReviewGaps))
			} else {
				p := &printer{w: cmd.OutOrStdout()}
				for _, gap := range o.fleetReviewGaps {
					p.f("需复核：%s\n", coverageGapText(gap))
				}
				printUsage(p, a, uses, verbosity > 0)
				err = p.err
			}
			if err == nil && len(o.fleetReviewGaps) > 0 {
				return errUndecided
			}
			return err
		},
	}
	cmd.Flags().StringVar(&addr, "addr", "", "要查找的地址、网段或范围")
	cmd.Flags().BoolVar(&withAny, "include-any", false, "纳入任意地址对象及源端或目的端为任意地址的策略")
	cmd.Flags().CountVarP(&verbosity, "verbose", "v", "展开更大网段的引用、策略引用对象及配置原文")
	return cmd
}

// addressUse is the usage of the searched addresses on one firewall.
type addressUse struct {
	query.Usage

	Device    string
	Cluster   string
	Evaluated inventory.Device
	details   map[string]access.RuleDetail
}

// precise reports a relation that a change of the searched addresses
// touches: the object or rule side is them, lies within them, or overlaps
// them. A side that only contains them is a broader network.
func precise(r traffic.Relation) bool {
	return r == traffic.RelationEqual || r == traffic.RelationSubset || r == traffic.RelationOverlap
}

func printUsage(p *printer, a traffic.AddressSet, uses []addressUse, verbose bool) {
	found, objects, rules, exact := 0, 0, 0, 0
	for _, u := range uses {
		if len(u.Objects)+len(u.Rules) > 0 {
			found++
		}
		objects += len(u.Objects)
		rules += len(u.Rules)
		for _, ob := range u.Objects {
			if precise(ob.Relation) {
				exact++
			}
		}
		for _, r := range u.Rules {
			if precise(r.Source) || precise(r.Destination) {
				exact++
			}
		}
	}
	if found == 0 {
		scope := itoa(len(uses)) + " 个防火墙或 HA 集群"
		if len(uses) == 1 {
			scope = uses[0].Device
		}
		p.f("结论：已核查 %s，在可解析的地址范围中未找到与 %s 相关的对象或策略\n", scope, a)
		return
	}
	p.f("结论：%s 涉及 %d 个防火墙或 HA 集群，共 %d 个对象、%d 条策略。其中 %d 项与查询范围相等、在其之内或部分重叠\n", a, found, objects, rules, exact)
	for _, u := range uses {
		if len(u.Objects)+len(u.Rules) == 0 {
			continue
		}
		printDeviceUsage(p, u, verbose)
	}
}

// printDeviceUsage writes one firewall: the precise references, then the
// broader networks, counted unless verbose.
func printDeviceUsage(p *printer, u addressUse, verbose bool) {
	p.f("\n━━ %s", u.Device)
	if u.Cluster != u.Evaluated.Name {
		p.f("（集群 %s）", u.Cluster)
	}
	p.f("\n")
	var broadObjects, broadRules int
	for _, ob := range u.Objects {
		if precise(ob.Relation) || verbose {
			p.f("  对象 %s：%s\n", ob.Name, usageRelation(ob.Relation))
		} else {
			broadObjects++
		}
	}
	objects := newRuleObjectSet(nil)
	for _, r := range u.Rules {
		if precise(r.Source) || precise(r.Destination) || verbose {
			p.f("  %s：%s\n", configuredRule(r.Rule), sidesText(r))
			if d, ok := u.details[r.Rule.ID()]; ok {
				objects.printBefore(p, "    ", d, false)
				if len(d.ConfigLines) > 0 {
					p.commandBlock("    ", "配置原文", d.ConfigLines)
				} else {
					p.f("    配置来源未记录该策略原文\n")
				}
				p.f("\n")
			}
		} else {
			broadRules++
		}
	}
	if broadObjects+broadRules > 0 {
		p.f("  包含所查地址的更大网段：对象 %d 个、策略 %d 条（-v 查看名称和引用位置）\n", broadObjects, broadRules)
	}
}

// configuredRule identifies a configuration reference even when the device skips it.
func configuredRule(r *firemon.SecurityRule) string {
	s := r.Spec()
	state := actionName(s.Action)
	if s.Disabled {
		state += "，已禁用"
	}
	if s.Incomplete != "" {
		state += "，设备忽略：" + zhReason(s.Incomplete)
	}
	zones := zonePair(zoneList(s.From), zoneList(s.To))
	switch s.Scope {
	case firemon.ZoneScopeIntra:
		zones += "（同区域）"
	case firemon.ZoneScopeInter:
		zones += "（跨区域）"
	case firemon.ZoneScopeAny:
	}
	return hitLabel(s.ID, s.Name) + "（第 " + itoa(r.RuleNumber()) + " 条，" + state + "，" + zones + "）"
}

func sidesText(r query.RuleUse) string {
	var parts []string
	if r.Source != traffic.RelationDisjoint {
		parts = append(parts, "源 "+usageRelation(r.Source))
	}
	if r.Destination != traffic.RelationDisjoint {
		parts = append(parts, "目的 "+usageRelation(r.Destination))
	}
	return strings.Join(parts, "，")
}

func actionName(a firemon.Action) string {
	switch a {
	case firemon.ActionPermit:
		return "放通"
	case firemon.ActionDeny:
		return "拒绝"
	case firemon.ActionUnset:
	}
	return "动作未知"
}

// usageJSON retains the assessed member for both single and fleet queries.
func usageJSON(uses []addressUse, gaps []inventory.CoverageGap) any {
	type objectView struct {
		Name     string `json:"name"`
		Relation string `json:"relation"`
	}
	type ruleView struct {
		RuleID      string             `json:"rule_id"`
		Name        string             `json:"name,omitempty"`
		RuleNumber  int                `json:"rule_number"`
		Action      firemon.Action     `json:"action"`
		Disabled    bool               `json:"disabled,omitempty"`
		Incomplete  string             `json:"incomplete,omitempty"`
		Source      string             `json:"source"`
		Destination string             `json:"destination"`
		Definition  *access.RuleDetail `json:"definition,omitempty"`
	}
	type deviceView struct {
		Device      string                 `json:"device"`
		Evaluated   inventory.Device       `json:"evaluated_member,omitzero"`
		Cluster     string                 `json:"cluster"`
		Objects     []objectView           `json:"objects"`
		Rules       []ruleView             `json:"rules"`
		CoverageGap *inventory.CoverageGap `json:"coverage_gap,omitempty"`
	}
	out := make([]deviceView, 0, len(uses)+len(gaps))
	for _, u := range uses {
		d := deviceView{Device: u.Device, Cluster: u.Cluster, Evaluated: u.Evaluated, Objects: []objectView{}, Rules: []ruleView{}}
		for _, ob := range u.Objects {
			d.Objects = append(d.Objects, objectView{ob.Name, usageRelation(ob.Relation)})
		}
		for _, r := range u.Rules {
			spec := r.Rule.Spec()
			view := ruleView{
				RuleID: r.Rule.ID(), Name: spec.Name, RuleNumber: r.Rule.RuleNumber(), Action: spec.Action, Disabled: spec.Disabled, Incomplete: spec.Incomplete,
				Source: usageRelation(r.Source), Destination: usageRelation(r.Destination),
			}
			if detail, ok := u.details[spec.ID]; ok {
				view.Definition = &detail
			}
			d.Rules = append(d.Rules, view)
		}
		out = append(out, d)
	}
	for _, gap := range gaps {
		out = append(out, deviceView{Device: cmp.Or(gap.Member, gap.ClusterID), Cluster: gap.ClusterID,
			Objects: []objectView{}, Rules: []ruleView{}, CoverageGap: &gap})
	}
	return out
}

// usageRelation says how an object or rule side relates to the searched
// addresses, from the object's point of view.
func usageRelation(r traffic.Relation) string {
	switch r {
	case traffic.RelationEqual:
		return "相等"
	case traffic.RelationSuperset:
		return "包含所查地址"
	case traffic.RelationSubset:
		return "在所查地址之内"
	case traffic.RelationOverlap:
		return "部分重叠"
	case traffic.RelationDisjoint:
		return "-"
	case traffic.RelationUnset:
	}
	return r.String()
}

func itoa(n int) string { return strconv.Itoa(n) }
