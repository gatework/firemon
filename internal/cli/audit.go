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
		Long:    "根据配置检查放通范围、规则顺序、有效期和对象引用。默认按问题汇总，-v 列出策略位置、对象类型和判定依据。用 firemon converge 复核哪些发现可纳入清理方案，用 firemon health 查看多台设备的处理优先级。",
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
	if len(r.Incomplete) > 0 {
		p.f("覆盖分析未完成的策略：%s\n", strings.Join(r.Incomplete, "、"))
	}
	if len(r.Findings) == 0 {
		p.f("本次配置审计未发现问题项\n")
		return
	}
	if verbose {
		printAuditDetails(p, r, fw)
		return
	}
	var kinds []audit.Kind
	counts := map[audit.Kind]int{}
	subjects := map[audit.Kind][]string{}
	for _, f := range r.Findings {
		if counts[f.Kind] == 0 {
			kinds = append(kinds, f.Kind)
		}
		counts[f.Kind]++
		if len(subjects[f.Kind]) < 4 {
			subjects[f.Kind] = append(subjects[f.Kind], auditSubject(f, fw, false))
		}
	}
	rows := [][]string{{"问题", "数量", "策略或对象"}}
	for _, k := range kinds {
		names := strings.Join(subjects[k], "、")
		if len(subjects[k]) == 4 && counts[k] > 4 {
			names += " 等"
		}
		rows = append(rows, []string{text(auditKindText, k, k.String()), itoa(counts[k]), names})
	}
	columns(p, "", rows)
	p.f("\n用 -v 查看策略位置、对象类型及逐项依据。\n")
}

func printAuditDetails(p *printer, r audit.Report, fw *firemon.Firewall) {
	detail := make([][]string, 0, len(r.Findings))
	for _, f := range r.Findings {
		d := zhReason(f.Detail)
		if len(f.By) > 0 {
			var covering []string
			for _, id := range f.By {
				covering = append(covering, auditRule(fw, id, true))
			}
			by := "被 " + strings.Join(covering, "、") + " 覆盖"
			if d != "" {
				by += "。" + d
			}
			d = by
		}
		detail = append(detail, []string{text(auditKindText, f.Kind, f.Kind.String()), auditSubject(f, fw, true), d})
	}
	p.f("\n")
	p.table("问题\t策略/对象\t说明", detail)
}

func auditSubject(f audit.Finding, fw *firemon.Firewall, verbose bool) string {
	if f.Object != "" {
		return text(objectKindText, f.ObjectKind, f.ObjectKind.String()) + " " + f.Object
	}
	return auditRule(fw, f.Rule, verbose)
}

func auditRule(fw *firemon.Firewall, id string, verbose bool) string {
	if r, ok := fw.Rule(id); ok {
		if verbose {
			return configuredRule(r)
		}
		return hitLabel(r.ID(), r.Spec().Name)
	}
	return "策略 " + id
}
