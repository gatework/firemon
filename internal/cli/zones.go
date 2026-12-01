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
			"到达该区域的策略引用的目的地址。取 IPv4 /8 至 /32 的前缀，细于 /16 的按 /16 汇总。每个网段至少需要 2 条不同策略，且达到该区域最高条数的 10%。\n" +
			"名称含 untrust、outside、external、wan 或 internet 的区域视为外侧。无此名称时选策略涉及网段最多的区域。\n" +
			"可信度 high 表示建议网段与外侧观察网段无重叠，low 表示有重叠，none 表示缺少达到门槛的内侧网段。",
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
		p.f("  # %q：可信度 %s%s\n", s.Cluster, s.Confidence, confidenceNote(s.Confidence))
		if len(s.Members) > 1 && len(s.DeclaredActive) < len(s.Members) {
			p.f("  # 清单缺少成员的主备角色，请核对设备状态后填写。\n")
		}
		for i, name := range s.Members {
			printSuggestedMember(p, s, i, name)
		}
	}
}

// printSuggestedMember writes one member's entry; the first carries the
// evidence.
func printSuggestedMember(p *printer, s inventory.Suggestion, i int, name string) {
	p.f("  - name: %q\n", name)
	if s.Cluster != name || len(s.Members) > 1 {
		p.f("    cluster: %q\n", s.Cluster)
	}
	if active, declared := s.DeclaredActive[name]; declared {
		role := "backup"
		if active {
			role = "active"
		}
		p.f("    role: %s\n", role)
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
	line := "      - {zone: " + strconv.Quote(z.Zone)
	if z.Protected {
		line += ", protected: true"
	}
	line += ", networks: [" + strings.Join(nets, ", ") + "]}"
	switch {
	case len(nets) == 0:
		line += "   # TODO 达到证据门槛的网段为空，请手工填写"
	case evidence && len(z.Evidence) > 0:
		ev := make([]string, len(z.Evidence))
		for j, n := range z.Evidence {
			ev[j] = strconv.Itoa(n)
		}
		line += "   # 各网段对应的不同策略数 " + strings.Join(ev, "/")
	}
	return line
}

func confidenceNote(c string) string {
	switch c {
	case "high":
		return "（内外两侧网段不重叠）"
	case "low":
		return "（内外两侧网段重叠，请人工确认）"
	default:
		return "（缺少达到证据门槛的内侧网段）"
	}
}
