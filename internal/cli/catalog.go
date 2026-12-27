package cli

import (
	"cmp"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/catalog"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/traffic"
	"github.com/gatework/netops/v2/config"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
)

// The config menu owns the operator-facing --objects action.
func newObjectsCmd(o *options) *cobra.Command {
	var filter catalog.Filter
	var kind, address, service string
	var detail bool
	cmd := &cobra.Command{
		Use: "objects", Hidden: true, Short: "查询配置对象和引用关系",
		Example: "  firemon config --objects --kind service --service 22\n  firemon config --objects --name TCP_22 -v",
		Args:    usageArgs(cobra.NoArgs),
		RunE: func(cmd *cobra.Command, _ []string) error {
			if filter.Offset < 0 || filter.Limit < 1 || filter.Limit > 500 {
				return &usageError{errors.New("--offset 从 0 开始，--limit 范围为 1 至 500")}
			}
			filter.Kind = catalog.Kind(kind)
			if kind != "" && !filter.Kind.Valid() {
				return &usageError{fmt.Errorf("不支持的配置对象类型 %q", kind)}
			}
			var err error
			if address != "" {
				filter.Address, err = traffic.ParseAddressSet(address)
				if err != nil {
					return &usageError{err}
				}
			}
			if service != "" {
				filter.Service, err = intake.ParseService(service)
				if err != nil {
					return &usageError{err}
				}
			}
			index, err := o.catalogIndex(cmd)
			if err != nil {
				return err
			}
			page := index.Find(filter)
			result := catalogResult{Page: page, MissingMembers: o.missingConfigs}
			if detail {
				result.describe(index)
			}
			if o.json {
				err = o.writeReadResult(cmd, result)
			} else {
				err = result.print(cmd, index, detail)
			}
			if err == nil && len(result.MissingMembers) > 0 {
				return errUndecided
			}
			return err
		},
	}
	f := cmd.Flags()
	f.StringVar(&kind, "kind", "", "对象类型，如 address、service-group、security-rule、static-nat")
	f.StringVar(&filter.Name, "name", "", "设备上的对象名或规则 ID")
	f.StringVar(&address, "address", "", "与对象范围相交的 IP、网段或地址范围")
	f.StringVar(&service, "service", "", "与服务范围相交的端口或协议/端口")
	f.StringVar(&filter.VirtualSystem, "vsys", "", "虚拟系统名称")
	f.IntVar(&filter.Offset, "offset", 0, "跳过前几项")
	f.IntVar(&filter.Limit, "limit", 50, "每页条数")
	f.BoolVarP(&detail, "verbose", "v", false, "显示配置原文、直接引用和使用位置")
	return cmd
}

type catalogResult struct {
	catalog.Page
	References     []catalog.Reference `json:"references,omitempty"`
	GroupMembers   []catalog.Expansion `json:"group_members,omitempty"`
	ReferencedBy   []catalog.Reference `json:"referenced_by,omitempty"`
	MissingMembers []string            `json:"missing_members,omitempty"`
}

func (r *catalogResult) describe(index *catalog.Index) {
	for _, obj := range r.Objects {
		r.References = append(r.References, index.References(obj.ID)...)
		r.ReferencedBy = append(r.ReferencedBy, index.ReferencedBy(obj.ID)...)
		if group, ok := index.ExpandMembers(obj.ID); ok {
			r.GroupMembers = append(r.GroupMembers, group)
		}
	}
}

func (r *catalogResult) print(cmd *cobra.Command, index *catalog.Index, detail bool) error {
	p := &printer{w: cmd.OutOrStdout()}
	p.f("共 %d 个对象，本页 %d 个\n", r.Total, len(r.Objects))
	groups := make(map[catalog.ID]catalog.Expansion, len(r.GroupMembers))
	for _, group := range r.GroupMembers {
		groups[group.Group] = group
	}
	for _, obj := range r.Objects {
		id := obj.ID
		p.f("%s  %s  %s  %s", id.DeviceID, strings.Join(compactNames(id.View, id.VirtualSystem, string(id.Scope), id.VirtualRouter, id.Table, id.Path), "/"), id.Kind, id.Name)
		if obj.RuleNumber > 0 {
			p.f("（第 %d 条）", obj.RuleNumber)
		}
		p.f("  %s\n", strings.Join(obj.Values, "、"))
		if detail {
			p.commandLines("    ", obj.Source.Lines)
			if group, ok := groups[id]; ok {
				printGroupMembers(p, group)
			}
			for _, edge := range index.References(id) {
				status := ""
				if !edge.Resolved {
					status = "（未解析）"
				}
				p.f("    引用 %s  %s %s%s\n", edge.Role, edge.To.Kind, edge.To.Name, status)
			}
			for _, edge := range index.ReferencedBy(id) {
				p.f("    被 %s %s 引用（%s）\n", edge.From.Kind, edge.From.Name, edge.Role)
			}
		}
	}
	if r.NextOffset > 0 {
		p.f("下一页 --offset %d\n", r.NextOffset)
	}
	if len(r.MissingMembers) > 0 {
		p.f("缺少配置　%s\n", strings.Join(r.MissingMembers, "、"))
	}
	return p.err
}

func printGroupMembers(p *printer, group catalog.Expansion) {
	for _, member := range group.Members {
		p.f("    展开成员 %s %s（%s）\n", member.Kind, member.Name, member.Scope)
	}
	for _, cycle := range group.Cycles {
		p.f("    成员循环 %s → %s\n", cycle.From.Name, cycle.To.Name)
	}
	for _, edge := range group.Unresolved {
		p.f("    未解析成员 %s → %s\n", edge.From.Name, edge.To.Name)
	}
}

func compactNames(values ...string) []string {
	out := values[:0]
	for _, value := range values {
		if value != "" {
			out = append(out, value)
		}
	}
	return out
}

type catalogInputs struct {
	raw      []catalog.Configuration
	compiled []catalog.CompiledConfiguration
}

func (i *catalogInputs) add(id, view, observation string, configs []*firemon.Config, fw *firemon.Firewall) {
	if fw != nil && len(configs) == 1 {
		i.compiled = append(i.compiled, catalog.CompiledConfiguration{DeviceID: id, View: view, ObservationID: observation, Firewall: fw})
		return
	}
	for _, cfg := range configs {
		i.raw = append(i.raw, catalog.Configuration{DeviceID: id, View: view, ObservationID: observation, Config: cfg})
	}
}

func (o *options) catalogIndex(cmd *cobra.Command) (*catalog.Index, error) {
	var inputs catalogInputs
	switch {
	case o.pinned != nil:
		rows, err := o.fixedMembers()
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			m, ok := o.pinned.MemberByHost(row.Device.Mgmt)
			if !ok || len(m.Views) == 0 {
				o.missingConfigs = append(o.missingConfigs, row.Device.ID)
				continue
			}
			inputs.add(row.Device.ID, row.Device.Labels["view"], o.pinned.ID, m.Views, m.Firewall)
		}
	case o.file != "":
		p, raw, err := o.sourcePlatform(cmd.Context())
		if err != nil {
			return nil, err
		}
		views, err := p.ParseViewsContext(cmd.Context(), raw)
		if err != nil {
			return nil, err
		}
		id := o.device.host
		if len(views) > 0 {
			id = cmp.Or(id, views[0].Hostname)
		}
		inputs.add(cmp.Or(id, filepath.Base(o.file)), "", string(evidence.DigestString(raw)), views, nil)
	case o.fleetProfile() != nil:
		if err := o.catalogFleet(cmd, &inputs); err != nil {
			return nil, err
		}
	case o.single():
		l, _, err := o.load(cmd.Context())
		if err != nil {
			return nil, err
		}
		inputs.add(cmp.Or(l.Host, l.Config.Hostname), "", l.Evidence.Fingerprint, []*firemon.Config{l.Config}, l.Firewall)
	default:
		members, err := o.firewallMembers(cmd)
		if err != nil {
			return nil, err
		}
		for _, m := range members {
			inputs.add(cmp.Or(m.id, m.name), m.view, m.observation, m.catalogViews(), m.loaded.Firewall)
		}
	}
	return catalog.NewWithCompiled(inputs.raw, inputs.compiled...)
}

func (o *options) catalogFleet(cmd *cobra.Command, inputs *catalogInputs) error {
	ctx := cmd.Context()
	topology, err := o.topologyEntries(cmd.Context())
	if err != nil {
		return err
	}
	configs, targets, err := o.openFirewallFleet(ctx, len(topology) > 0, false)
	if err != nil {
		return err
	}
	for _, target := range targets {
		reader := *o
		reader.profile = o.fleetProfile()
		d := target.device
		l, p, err := reader.loadConfiguration(ctx, configs, d, true)
		if err != nil {
			missing, ok := errors.AsType[*evidenceReadError](err)
			if !ok || !o.read.Offline || !errors.Is(err, config.ErrNotArchived) {
				return err
			}
			o.missingConfigs = append(o.missingConfigs, d.ID)
			o.fleetEvidence = append(o.fleetEvidence, *missing.freshness)
			continue
		}
		views := []*firemon.Config{l.Config}
		if l.Config == nil {
			views, err = p.ParseViewsContext(ctx, l.Raw)
			if err != nil {
				return fmt.Errorf("%s: %w", d.Label(), err)
			}
			if reader.evidence.Failure == failure.CodeInvalid {
				reader.evidence.Failure = ""
			}
		}
		o.fleetEvidence = append(o.fleetEvidence, *reader.evidence)
		o.readErr = errors.Join(o.readErr, reader.readErr)
		inputs.add(d.ID, d.Labels["view"], string(reader.evidence.Digest), views, l.Firewall)
	}
	return nil
}
