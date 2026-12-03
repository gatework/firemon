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
		Short: "核对透明和混合防火墙的安全区域与网段归属",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "suggest",
		Short: "从策略引用推断二层区域保护的 IPv4 网段，输出清单草案",
		Long: "通过二层区域转发时，需要用区域与网段绑定来定位流量。本命令从已有策略的入区域与源地址、出区域与目的地址推断绑定，列出证据供管理员核对后录入设备清单。\n" +
			"取 IPv4 /8 至 /32 的前缀，细于 /16 的按 /16 汇总。每个网段至少需要 2 条不同策略，且达到该区域最高条数的 10%。\n" +
			"名称含 untrust、outside、external、wan 或 internet 的区域视为外侧。无此名称时选策略涉及网段最多的区域。\n" +
			"可信度 high 表示建议网段与外侧观察网段无重叠，low 表示有重叠，none 表示缺少达到门槛的内侧网段。",
		Example: "  firemon zones suggest --environment lab --snapshot ID --topology fleet.yml",
		Args:    usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if o.profile == nil && o.fixedSet == nil {
				return &usageError{errors.New("请用 --environment 选择设备环境，或用 --snapshot 选择已导入的配置")}
			}
			inv, _, err := o.inventory(cmd)
			if err != nil {
				return err
			}
			suggestions := inv.SuggestZones()
			if o.json {
				return writeJSON(cmd, suggestions)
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
		p.f("# 没有需要补充区域绑定的透明防火墙：每台都已在设备清单中声明，或没有二层区域\n")
		return
	}
	p.f("# 二层区域绑定草案。核对后将 zones 合并到清单中对应名称的设备，保留已有的快照、管理地址和角色设置。\n")
	p.f("# protected: true 的区域是本墙保护的网段；外侧区域绑定 0.0.0.0/0\n")
	p.f("firewalls:\n")
	for _, s := range ss {
		p.f("  # %q：可信度 %s%s\n", s.Cluster, s.Confidence, confidenceNote(s.Confidence))
		if len(s.Members) > 1 {
			p.f("  # 推断依据：成员 %q 的配置\n", s.EvaluatedMember)
		}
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
