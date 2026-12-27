package cli

import (
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/intake"
)

// intentFlags extend the traffic flags with what a new rule records.
type intentFlags struct {
	trafficFlags
	nat                         natFlags
	name, description, schedule string
	noLog, strict               bool
	overrideDeny                bool
	logSetting                  string
}

func (i *intentFlags) register(cmd *cobra.Command) {
	i.trafficFlags.register(cmd)
	f := cmd.Flags()
	f.StringVar(&i.name, "name", "", "新建策略名称，例如工单号（默认 P-日期-序号，如 P-20261118-001）")
	f.StringVar(&i.description, "description", "", "新建策略描述（默认 名称-By-Firemon）")
	f.StringVar(&i.schedule, "schedule", "", "新建策略使用的已有时间计划")
	f.BoolVar(&i.noLog, "no-log", false, "新建策略不开启日志（默认记录会话开始和结束）")
	f.BoolVar(&i.overrideDeny, "override-deny", false, "设计显式拒绝的例外，需核实审批范围与冲突规则")
	f.BoolVar(&i.strict, "strict", false, "严格核查现状，保留未确定的条件。变更验证始终使用严格模式")
	i.nat.register(f)
}

func (i *intentFlags) intent(p *printer, opts intake.Options) (design.Intent, error) {
	opts.Application = i.application
	request, err := intake.Parse(i.src, i.dst, i.service, opts)
	if err != nil {
		printNotes(p, request.Notes)
		return design.Intent{}, &usageError{err}
	}
	nat, err := i.nat.intent()
	if err != nil {
		return design.Intent{}, &usageError{err}
	}
	scope, err := request.SingleScope()
	if err != nil {
		return design.Intent{}, &usageError{err}
	}
	intent := design.ForScope(scope)
	intent.Strict = i.strict
	intent.FromZone, intent.ToZone, intent.VirtualRouter = i.fromZone, i.toZone, i.vr
	intent.Name, intent.Description, intent.Schedule = i.name, i.description, i.schedule
	intent.NoLog, intent.LogSetting, intent.NAT = i.noLog, i.logSetting, nat
	intent.Override = i.overrideDeny
	return intent, nil
}

func printProposal(p *printer, plan *design.Plan, fw *firemon.Firewall, verbosity int) {
	p.f("方案：%s，已验证：%s，变更 %d 项\n", text(planStatusText, plan.Status, plan.Status.String()), yesNo(plan.Verified), len(plan.Changes))
	if verbosity > 0 {
		p.f("配置基线 %s\n", plan.Baseline)
	}
	if plan.VerifyError != "" {
		p.f("验证未通过：%s\n", planNote(plan.VerifyError))
	}
	if n := plan.NAT; n != nil {
		p.f("NAT：%s", text(natStatusText, n.Status, n.Status.String()))
		switch {
		case len(n.Existing) > 0:
			p.f("，由 NAT 规则 %s 完成", strings.Join(n.Existing, ","))
		case n.Rule != "":
			p.f("，规则 %s", n.Rule)
			if n.Before != "" {
				p.f("，放在 %s 之前（NAT 按顺序首条命中）", n.Before)
			}
		}
		if n.Address != "" {
			p.f("，地址 %s", n.Address)
		}
		if n.Interface != "" {
			p.f("，使用 %s 的接口地址", n.Interface)
		}
		if n.Reused {
			p.f("（复用已有地址）")
		}
		if n.Reason != "" {
			p.f("：%s", zhReason(n.Reason))
		}
		p.f("\n")
	}
	for _, c := range plan.Conflicts {
		p.f("冲突：策略 %s 拒绝 %s → %s 的 %s\n", c.RuleID, c.From, c.To, c.Text)
	}
	for _, u := range plan.Unknown {
		p.f("无法设计：%s\n", planNote(u))
	}
	for _, w := range plan.Warnings {
		p.f("注意：%s\n", planNote(w))
	}
	if len(plan.Changes) > 0 {
		for _, w := range passedDenies(plan, fw) {
			p.f("风险：新策略排在拒绝策略 %s 之前，本次申请的流量将优先放通，请核对授权。\n", w)
		}
		if verbosity > 0 {
			for _, c := range plan.Changes {
				p.f("  %s\n", changeText(c))
			}
		}
	}
}

// printNativeScript preserves the vendor renderer's order and indentation in both directions.
func printNativeScript(p *printer, script design.Script) {
	p.commandBlock("  ", "变更命令：", script.Commands)
	p.commandBlock("  ", "回退命令：", script.Rollback)
}
