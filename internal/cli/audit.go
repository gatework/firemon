package cli

import (
	"cmp"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/audit"
)

func newAuditCmd(o *options) *cobra.Command {
	var verbosity int
	cmd := &cobra.Command{
		Use:     "audit",
		Short:   "检查单台防火墙的冗余、遮蔽、过期策略及闲置对象",
		Long:    "根据配置检查放通范围、规则顺序、有效期和对象引用。默认按问题汇总，-v 列出受影响的策略、对象和判定依据。可用 firemon converge plan 验证可清理项，或用 firemon health 查看多台设备的处理优先级。",
		Example: "  firemon audit --environment lab --select id=edge-a --offline -v",
		Args:    usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			loaded, _, err := o.load(cmd.Context())
			if err != nil {
				return err
			}
			r, err := audit.RunContext(cmd.Context(), loaded.Firewall, audit.Options{Now: o.deps.Now})
			if err != nil {
				return err
			}
			if o.json {
				return o.writeReadResult(cmd, r)
			}
			p := &printer{w: cmd.OutOrStdout()}
			p.f("审计对象 %s，共 %d 条安全策略，发现 %d 项\n", cmp.Or(loaded.Config.Hostname, loaded.Host, loaded.Evidence.File, "当前配置"), len(loaded.Config.Rules), len(r.Findings))
			printAudit(p, r, loaded.Firewall, verbosity > 0)
			return p.err
		},
	}
	cmd.Flags().CountVarP(&verbosity, "verbose", "v", "显示发现涉及的策略、对象及原因")
	return cmd
}

// printAudit counts the findings by kind, in the order they first appear;
// verbose lists each.
func printAudit(p *printer, r audit.Report, fw *firemon.Firewall, verbose bool) {
	var kinds []audit.Kind
	counts := map[audit.Kind]int{}
	subjects := map[audit.Kind][]string{}
	for _, f := range r.Findings {
		if counts[f.Kind] == 0 {
			kinds = append(kinds, f.Kind)
		}
		counts[f.Kind]++
		if len(subjects[f.Kind]) < 4 {
			subject := cmp.Or(f.Rule, f.Object)
			if rule, ok := fw.Rule(f.Rule); ok {
				subject = ruleLabel(rule)
			}
			if subject != "" {
				subjects[f.Kind] = append(subjects[f.Kind], subject)
			}
		}
	}
	if len(kinds) == 0 {
		p.f("本次配置审计未发现问题项\n")
	}
	rows := [][]string{{"问题", "数量", "策略或对象"}}
	for _, k := range kinds {
		names := strings.Join(subjects[k], "、")
		if len(subjects[k]) == 4 && counts[k] > 4 {
			names += " 等"
		}
		rows = append(rows, []string{text(auditKindText, k, k.String()), itoa(counts[k]), names})
	}
	if len(kinds) > 0 {
		columns(p, "", rows)
	}
	if len(r.Incomplete) > 0 {
		p.f("覆盖分析未完成的策略：%s\n", strings.Join(r.Incomplete, ","))
	}
	if !verbose {
		if len(kinds) > 0 {
			p.f("\n用 -v 查看逐项依据及覆盖它的策略。\n")
		}
		return
	}
	printAuditDetails(p, r, fw)
}

func printAuditDetails(p *printer, r audit.Report, fw *firemon.Firewall) {
	detail := make([][]string, 0, len(r.Findings))
	label := func(id string) string {
		if rule, ok := fw.Rule(id); ok {
			return configuredRule(rule)
		}
		return id
	}
	for _, f := range r.Findings {
		subject := label(f.Rule)
		if subject == "" {
			subject = f.Object
		}
		d := zhReason(f.Detail)
		if len(f.By) > 0 {
			var covering []string
			for _, id := range f.By {
				covering = append(covering, label(id))
			}
			d = "被 " + strings.Join(covering, "、") + " 覆盖"
		}
		detail = append(detail, []string{text(auditKindText, f.Kind, f.Kind.String()), subject, d})
	}
	p.f("\n")
	p.table("问题\t策略/对象\t说明", detail)
}
