package cli

import (
	"errors"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/inventory"
)

func newZonesCmd(o *options) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "zones",
		Short: "透明（二层）防火墙的区域网段：从策略推断绑定建议",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "suggest [--backup-dir 备份目录] [--inventory 清单文件]",
		Short: "为未声明网段的透明（二层）防火墙生成库存区域绑定建议（YAML），附证据，确认后粘贴进库存",
		Long: "透明防火墙不按路由转发，firemon 无法从路由判断两端在哪个区域；库存里没有绑定时，查询按三层路由判定并把\n" +
			"“不经过透明网段”列为前提。本命令从策略推断每个二层区域背后的网段：从该区域出发的策略引用的源地址、\n" +
			"到达该区域的策略引用的目的地址，按 /16 汇总，至少 2 条策略引用；名称含 untrust/outside 的区域视为外侧（0.0.0.0/0）。\n" +
			"可信度：high 内外两侧没有重叠的网段；low 有重叠（虚拟线常见），需人工确认；none 策略未按二层区域书写，需手工补充。",
		Args: usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.inventoryFile == "" && o.backupDir == "" {
				return &usageError{errors.New("需要 --backup-dir 备份目录，或 --inventory 清单文件与快照")}
			}
			inv, _, err := o.inventory(cmd)
			if err != nil {
				return err
			}
			suggestions := inv.SuggestZones()
			if o.json {
				return writeJSON(cmd.OutOrStdout(), suggestions)
			}
			p := &printer{w: cmd.OutOrStdout()}
			printZoneSuggestions(p, suggestions)
			return p.err
		},
	})
	return cmd
}

// printZoneSuggestions writes the proposals as inventory YAML, the
// evidence and confidence as comments.
func printZoneSuggestions(p *printer, ss []inventory.Suggestion) {
	if len(ss) == 0 {
		p.f("# 没有需要补充区域绑定的透明防火墙：每台都已在库存中声明，或没有二层区域\n")
		return
	}
	p.f("# 透明（二层）防火墙的区域绑定建议：核对后粘贴到设备清单文件的 firewalls 下\n")
	p.f("# protected: true 的区域是本墙保护的网段；外侧区域绑定 0.0.0.0/0\n")
	p.f("firewalls:\n")
	for _, s := range ss {
		p.f("  # %s：可信度 %s%s\n", s.Cluster, s.Confidence, confidenceNote(s.Confidence))
		for i, name := range s.Members {
			printSuggestedMember(p, s, i, name)
		}
	}
}

// printSuggestedMember writes one member's entry; the first carries the
// evidence.
func printSuggestedMember(p *printer, s inventory.Suggestion, i int, name string) {
	p.f("  - name: %s\n", name)
	if len(s.Members) > 1 {
		role := "backup"
		if i == 0 {
			role = "active"
		}
		p.f("    cluster: %s\n    role: %s\n", s.Cluster, role)
	}
	if len(s.Zones) == 0 {
		p.f("    zones: []   # TODO 策略未按二层区域书写，请手工填写各区域网段\n")
		return
	}
	p.f("    zones:\n")
	for _, z := range s.Zones {
		p.f("%s\n", suggestedZoneLine(z, i == 0))
	}
}

func suggestedZoneLine(z inventory.ZoneSuggestion, evidence bool) string {
	nets := make([]string, len(z.Networks))
	for j, n := range z.Networks {
		nets[j] = n.String()
	}
	line := "      - {zone: " + z.Zone
	if z.Protected {
		line += ", protected: true"
	}
	line += ", networks: [" + strings.Join(nets, ", ") + "]}"
	switch {
	case len(nets) == 0:
		line += "   # TODO 没有策略按此区域引用地址，请手工填写"
	case evidence && len(z.Evidence) > 0:
		ev := make([]string, len(z.Evidence))
		for j, n := range z.Evidence {
			ev[j] = strconv.Itoa(n)
		}
		line += "   # 策略引用 " + strings.Join(ev, "/") + " 次"
	}
	return line
}

func confidenceNote(c string) string {
	switch c {
	case "high":
		return "（内外两侧网段不重叠）"
	case "low":
		return "（内外两侧有相同网段，可能是虚拟线或策略写得宽，请人工确认）"
	default:
		return "（没有证据）"
	}
}
