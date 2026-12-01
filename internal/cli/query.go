package cli

import (
	"cmp"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/firemon/query"
	"github.com/gatework/firemon/traffic"
)

func newUsageCmd(o *options) *cobra.Command {
	var addr string
	var withAny bool
	var verbosity int
	cmd := &cobra.Command{
		Use:   "usage --addr 地址",
		Short: "查找引用某个地址的对象和策略：一台防火墙，或从备份目录、设备清单查全网",
		Long: "列出地址对象和策略里引用该地址的地方。默认先列精确引用：对象或策略一侧就是该地址、落在所查范围内、\n" +
			"或与它部分重叠，服务器下线或改地址时需要修改；只是包含该地址的更大网段折叠为计数，-v 列出。\n" +
			"--backup-dir 备份目录或 --inventory 清单文件时逐台查找：\n" +
			"  firemon usage --addr 10.50.116.25 --backup-dir ~/Documents/2026-10-14",
		Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			a, err := traffic.ParseAddressSet(addr)
			if err != nil {
				return &usageError{err}
			}
			var targets []fleetCluster
			if (o.inventoryFile != "" || o.backupDir != "") && !o.single() {
				if targets, err = o.fleetClusters(cmd, nil); err != nil {
					return err
				}
			} else {
				loaded, _, err := o.load(cmd.Context())
				if err != nil {
					return err
				}
				name := cmp.Or(o.snapshot, loaded.Config.Hostname, "firewall")
				targets = []fleetCluster{{Name: name, Firewall: loaded.Firewall, Devices: []inventory.Device{{Name: name, Host: o.device.host, Evaluated: true}}}}
			}
			uses := make([]addressUse, len(targets))
			if err := eachParallel(cmd.Context(), len(targets), func(i int) {
				t := targets[i]
				uses[i] = addressUse{Device: t.Label(), Cluster: t.Name,
					Usage: query.New(t.Firewall, query.Options{Now: o.deps.Now}).Usage(a, withAny)}
			}); err != nil {
				return err
			}
			if o.json {
				return o.writeReadResult(cmd, usageJSON(uses))
			}
			p := &printer{w: cmd.OutOrStdout()}
			printUsage(p, a, uses, verbosity > 0)
			return p.err
		},
	}
	cmd.Flags().StringVar(&addr, "addr", "", "要查找的地址、网段或范围")
	cmd.Flags().BoolVar(&withAny, "include-any", false, "同时列出源或目的为任意地址的策略")
	cmd.Flags().CountVarP(&verbosity, "verbose", "v", "同时列出只是包含该地址的网段对象和策略")
	o.read.Bind(cmd)
	return cmd
}

// addressUse is the usage of the searched addresses on one firewall.
type addressUse struct {
	query.Usage

	Device  string
	Cluster string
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
		p.f("结论：%s 没有出现在%s的任何地址对象或策略中\n", a, scopeWord(len(uses)))
		return
	}
	p.f("结论：%s 出现在 %d 台防火墙的 %d 个对象、%d 条策略中，其中精确引用 %d 处（下线或改地址时需要修改）\n", a, found, objects, rules, exact)
	for _, u := range uses {
		if len(u.Objects)+len(u.Rules) == 0 {
			continue
		}
		printDeviceUsage(p, u, verbose)
	}
}

func scopeWord(n int) string {
	if n == 1 {
		return "该防火墙"
	}
	return " " + strconv.Itoa(n) + " 台防火墙"
}

// printDeviceUsage writes one firewall: the precise references, then the
// broader networks, counted unless verbose.
func printDeviceUsage(p *printer, u addressUse, verbose bool) {
	p.f("\n━━ %s\n", u.Device)
	var broadObjects, broadRules int
	for _, ob := range u.Objects {
		if precise(ob.Relation) || verbose {
			p.f("  对象 %s：%s\n", ob.Name, usageRelation(ob.Relation))
		} else {
			broadObjects++
		}
	}
	for _, r := range u.Rules {
		if precise(r.Source) || precise(r.Destination) || verbose {
			p.f("  %s %s：%s\n", hitLabel(r.Rule.ID(), r.Rule.Spec().Name), actionName(r.Rule.Action()), sidesText(r))
		} else {
			broadRules++
		}
	}
	if broadObjects+broadRules > 0 {
		p.f("  包含所查地址的更大网段：对象 %d 个、策略 %d 条（通常无需修改，-v 列出）\n", broadObjects, broadRules)
	}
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

// usageJSON keeps the single-firewall shape and adds the firewall.
func usageJSON(uses []addressUse) any {
	type objectView struct {
		Name     string `json:"name"`
		Relation string `json:"relation"`
	}
	type ruleView struct {
		Rule        string `json:"rule"`
		Source      string `json:"source"`
		Destination string `json:"destination"`
	}
	type deviceView struct {
		Device  string       `json:"device"`
		Cluster string       `json:"cluster"`
		Objects []objectView `json:"objects"`
		Rules   []ruleView   `json:"rules"`
	}
	out := make([]deviceView, 0, len(uses))
	for _, u := range uses {
		d := deviceView{Device: u.Device, Cluster: u.Cluster, Objects: []objectView{}, Rules: []ruleView{}}
		for _, ob := range u.Objects {
			d.Objects = append(d.Objects, objectView{ob.Name, usageRelation(ob.Relation)})
		}
		for _, r := range u.Rules {
			d.Rules = append(d.Rules, ruleView{ruleLabel(r.Rule), usageRelation(r.Source), usageRelation(r.Destination)})
		}
		out = append(out, d)
	}
	if len(out) == 1 {
		return map[string]any{"objects": out[0].Objects, "rules": out[0].Rules}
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
