package cli

import (
	"cmp"
	"errors"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/inventory"
)

func newParseCmd(o *options) *cobra.Command {
	var full, verbose bool
	cmd := &cobra.Command{
		Use:     "parse",
		Short:   "核对配置指纹、对象数量及影响离线分析的问题",
		Long:    "检查配置备份、快照或设备运行配置是否可用于策略分析。报告标识配置基线，汇总安全区域、接口、路由、对象、策略、NAT 和诊断。用 -v 查看行号或受影响的策略。",
		Example: "  firemon config --inspect --device-config edge.conf -v\n  firemon config --inspect --environment lab --snapshot ID --select id=edge-a --format json",
		Args:    usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if full && cmd.Flags().Changed("format") && !o.json {
				return &usageError{errors.New("--dump 以 JSON 输出完整配置，请移除 --format text 或指定 --format json")}
			}
			loaded, err := o.inspectionModel(cmd)
			if err != nil {
				return err
			}
			if full {
				return o.writeReadResult(cmd, loaded.Config)
			}
			s := summarize(loaded)
			if o.json {
				return o.writeReadResult(cmd, s)
			}
			p := &printer{w: cmd.OutOrStdout()}
			// PAN-OS set output carries no software version.
			device := inventory.Device{Name: s.Hostname, Host: s.Host}
			p.f("设备 %s  厂商 %s  版本 %s\n", orDash(device.Label()), s.Vendor, cmp.Or(s.Version, "未知（配置中没有版本信息）"))
			p.f("配置依据：%s\n", configurationEvidence(s.Evidence))
			if s.VirtualSystem != "" {
				p.f("策略虚拟系统 %s\n", s.VirtualSystem)
			}
			p.table("对象\t数量", s.rows())
			p.f("未解析行 %d 条，配置和策略诊断 %d 项", len(s.Diagnostics), len(s.Issues))
			if !verbose && len(s.Diagnostics)+len(s.Issues) > 0 {
				p.f("（-v 查看明细）")
			}
			p.f("\n")
			if !verbose {
				return p.err
			}
			for _, d := range s.Diagnostics {
				p.f("第 %d 行未能解析（%s）\n", d.Line, zhReason(d.Reason))
			}
			for _, i := range s.Issues {
				label := "无法离线判定"
				switch {
				case i.Kind == firemon.IssueKindConfig:
					label = "配置问题"
				case i.Kind.Conditional():
					label = "按条件匹配（查询时按前提判定）"
				}
				p.f("%s：%s\n", label, zhIssue(i))
			}
			return p.err
		},
	}
	cmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "逐项列出未解析行、配置问题及策略匹配条件")
	cmd.Flags().BoolVar(&full, "dump", false, "以 JSON 输出完整的解析结果，可能包含敏感的配置原文")
	return cmd
}

// summary is the parse report.
type summary struct {
	inventory.Evidence
	Host             string               `json:"host,omitempty"`
	Vendor           firemon.Vendor       `json:"vendor"`
	Hostname         string               `json:"hostname,omitempty"`
	VirtualSystem    string               `json:"virtual_system,omitempty"`
	Version          string               `json:"version"`
	TimeZone         string               `json:"time_zone,omitempty"`
	TimeZoneFallback bool                 `json:"time_zone_fallback,omitempty"`
	Counts           map[string]int       `json:"counts"`
	Diagnostics      []firemon.Diagnostic `json:"diagnostics"`
	// Issues are the configuration problems and what cannot be decided
	// offline in rules that are in force; disabled and incomplete rules
	// decide nothing.
	Issues []firemon.Issue `json:"issues"`
}

var countOrder = []string{"zones", "interfaces", "routes", "addresses", "address_groups", "services", "service_groups", "schedules", "rules", "conditional_rules", "undecidable_rules", "static_nats", "dynamic_nats"}

func summarize(loaded workflow.Loaded) summary {
	cfg, fw := loaded.Config, loaded.Firewall
	undecidable, conditional := 0, 0
	idle := map[string]bool{} // rules that decide nothing: disabled or incomplete
	for _, r := range fw.Rules() {
		switch {
		case r.Ignored() || r.Spec().Disabled:
			idle["rule "+r.ID()] = true
		case r.Conditional():
			conditional++
		case !r.Decidable():
			undecidable++
		}
	}
	issues := []firemon.Issue{}
	for _, is := range fw.Issues() {
		if is.Kind == firemon.IssueKindConfig || !idle[is.Object] {
			if is.Kind == firemon.IssueKindUnsupported {
				// Unsupported criteria can carry an entire unparsed device line.
				is.Reason = "unsupported rule condition"
			}
			issues = append(issues, is)
		}
	}
	// Keep source text in the explicit config dump only.
	diagnostics := make([]firemon.Diagnostic, len(cfg.Diagnostics))
	for i, d := range cfg.Diagnostics {
		diagnostics[i] = firemon.Diagnostic{Line: d.Line, Reason: d.Reason, Impact: d.Impact}
	}
	return summary{
		Evidence: loaded.Evidence, Host: loaded.Host, TimeZone: cfg.TimeZone, TimeZoneFallback: cfg.TimeZoneFallback,
		Vendor: cfg.Vendor, Hostname: cfg.Hostname, VirtualSystem: cfg.VirtualSystem, Version: cfg.Version,
		Counts: map[string]int{
			"zones": len(cfg.Zones), "interfaces": len(cfg.Interfaces), "routes": len(cfg.Routes),
			"addresses": len(cfg.Addresses), "address_groups": len(cfg.AddressGroups), "services": len(cfg.Services),
			"service_groups": len(cfg.ServiceGroups), "schedules": len(cfg.Schedules), "rules": len(cfg.Rules),
			"conditional_rules": conditional, "undecidable_rules": undecidable, "static_nats": len(cfg.StaticMappings), "dynamic_nats": len(cfg.NATRules),
		},
		Diagnostics: diagnostics,
		Issues:      issues,
	}
}

func (s summary) rows() [][]string {
	rows := make([][]string, 0, len(countOrder))
	for _, k := range countOrder {
		rows = append(rows, []string{text(countText, k, k), itoa(s.Counts[k])})
	}
	return rows
}
