package cli

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"

	"github.com/spf13/cobra"

	"github.com/gatework/netops/v2/change"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/inventory"
	"github.com/gatework/netops/v2/store"

	"github.com/gatework/firemon"
	"github.com/gatework/firemon/adapter/filestore"
	"github.com/gatework/firemon/design"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/planfile"
)

func (o *options) changeSource(cmd *cobra.Command) (workflow.Loaded, bootstrap.Platform, planfile.Binding, error) {
	var loaded workflow.Loaded
	var platform bootstrap.Platform
	var binding planfile.Binding
	if set := o.fixedSet; set != nil {
		var err error
		loaded, platform, binding.Target, err = o.loadFixed(cmd.Context())
		binding.Environment, binding.Snapshot = set.Manifest.Environment, set.ID
		return loaded, platform, binding, err
	}
	loaded, platform, err := o.load(cmd.Context())
	if err != nil {
		return loaded, platform, binding, err
	}
	ip, err := netip.ParseAddr(o.device.host)
	if err != nil {
		return loaded, platform, binding, &usageError{errors.New("请用 --host 指定计划的目标管理地址")}
	}
	key := platform.Vendor.PlatformKey()
	binding.Target = device.Device{Mgmt: ip, Platform: key, Name: loaded.Config.Hostname}.Normalize()
	if o.profile != nil {
		if o.evidence == nil || o.evidence.Receipt == nil {
			return loaded, platform, binding, errors.New("缺少设备身份回执")
		}
		binding.Environment = o.profile.Name
		inv, err := inventory.ReadFile(cmd.Context(), o.profile.Inventory)
		if err != nil {
			return loaded, platform, binding, err
		}
		target, ok := inv.ByAddr(ip)
		observed := o.evidence.Receipt.Device
		if !ok || target.ID != observed.ID || target.Mgmt != observed.Mgmt || target.Platform != observed.Platform {
			return loaded, platform, binding, errors.New("设备采集身份与清单不一致")
		}
		binding.Target = target
	}
	return loaded, platform, binding, err
}

func (o *options) changeCredentials(cmd *cobra.Command, p *filestore.StoredPlan) error {
	if o.deps.operatorEnvironment != "" && p.Environment != o.deps.operatorEnvironment {
		return &usageError{errors.New("设备回读要求方案绑定当前服务环境的清单成员")}
	}
	getenv := o.deps.Getenv
	layout := o.deps.layout()
	envFile, _ := cmd.Flags().GetString("env-file")
	if p.Environment != "" {
		profile, err := layout.ReadEnvironment(cmd.Context(), p.Environment, "")
		if err != nil {
			return err
		}
		if profile == nil {
			return errors.New("原设备环境不可用")
		}
		inv, err := inventory.ReadFile(cmd.Context(), profile.Inventory)
		if err != nil {
			return err
		}
		d, ok := inv.ByAddr(p.Target.Mgmt)
		if !ok || d.ID != p.Target.ID || d.Platform != p.Target.Platform || d.Name != p.Target.Name || d.Role != p.Target.Role || d.Site != p.Target.Site || d.Vendor != p.Target.Vendor || d.Model != p.Target.Model || d.Version != p.Target.Version || !maps.Equal(d.Labels, p.Target.Labels) {
			return errors.New("设备清单身份已改变")
		}
		if cmp.Or(profile.SSH.Port, 22) != p.SSHPort {
			return errors.New("设备环境的 SSH 端口已改变")
		}
		envFile = cmp.Or(envFile, profile.EnvFile)
		profile.EnvFile = envFile
		o.profile = profile
	}
	return o.overlayCredentials(cmd.Context(), cmp.Or(o.settings, layout.ConfigPath()), envFile, getenv)
}

// approvedPlan compares both inputs with the operator's confirmation before creating state.
func (o *options) approvedPlan(cmd *cobra.Command, root, ref, path, confirm string) (*filestore.StoredPlan, error) {
	var portable *planfile.Document
	if path != "" {
		doc, err := o.readReview(cmd, path)
		if err != nil {
			return nil, err
		}
		if string(doc.Digest()) != ref {
			return nil, &usageError{errors.New("--plan-file 与指定摘要不一致")}
		}
		if err := checkScope(cmd, doc); err != nil {
			return nil, err
		}
		portable = doc
	}
	if err := ncli.ConfirmDigest(evidence.Digest(ref), confirm); err != nil {
		return nil, err
	}
	p, err := filestore.LoadPlan(cmd.Context(), root, ref)
	if portable == nil || !(errors.Is(err, store.ErrNotFound) || errors.Is(err, os.ErrNotExist)) {
		if err == nil {
			err = checkScope(cmd, p.Document)
		}
		return p, err
	}
	b, err := o.portableBinding(cmd, portable)
	if err != nil {
		return nil, err
	}
	if err := o.matchEndpoint(cmd, &filestore.StoredPlan{Binding: b, Document: portable}); err != nil {
		return nil, err
	}
	if err := o.bindJournal(cmd); err != nil {
		return nil, err
	}
	if err := o.journals.StorePlan(cmd.Context(), portable, b, nil); err != nil {
		return nil, err
	}
	if err := o.indexChange(cmd, b.Environment, root, ref, "", ""); err != nil {
		return nil, err
	}
	return filestore.LoadPlan(cmd.Context(), root, ref)
}

func (o *options) portableBinding(cmd *cobra.Command, doc *planfile.Document) (planfile.Binding, error) {
	if b, ok := doc.Source(); ok {
		return b, nil
	}
	b := planfile.Binding{Target: doc.Target(), TimeZone: cmp.Or(o.timezone, "UTC"), TimeZoneFallback: o.timezoneDefault, SSHPort: cmp.Or(o.device.port, 22)}
	layout := o.deps.layout()
	profile, err := layout.ReadEnvironment(cmd.Context(), o.environmentName, "")
	if err != nil || profile == nil {
		return b, err
	}
	inv, err := inventory.ReadFile(cmd.Context(), profile.Inventory)
	if err != nil {
		return b, err
	}
	target, ok := inv.ByAddr(b.Target.Mgmt)
	if !ok || target.Platform != b.Target.Platform {
		return b, &usageError{errors.New("审批设备与环境清单不符")}
	}
	b.Environment, b.Target, b.SSHPort = profile.Name, target, cmp.Or(profile.SSH.Port, 22)
	return b, nil
}

func (o *options) matchEndpoint(cmd *cobra.Command, p *filestore.StoredPlan) error {
	if o.device.host != "" {
		ip, err := netip.ParseAddr(o.device.host)
		if err != nil || ip.Unmap() != p.Target.Mgmt {
			return &usageError{errors.New("管理地址与方案不一致")}
		}
	}
	if cmd.Flags().Changed("port") && o.device.port != p.SSHPort || o.vendor != "" && o.vendor != p.Document.Vendor().String() || o.environmentName != "" && o.environmentName != p.Environment {
		return &usageError{errors.New("设备身份与方案不一致")}
	}
	return nil
}

func (o *options) issuePlan(cmd *cobra.Command, in intentFlags, root, path string, verbosity int) error {
	var doc *planfile.Document
	var err error
	if path != "" {
		doc, err = o.readReview(cmd, path)
		if err != nil {
			return err
		}
	} else if in.src == "" || in.dst == "" || in.service == "" {
		return &usageError{errors.New("请指定 --src、--dst 和 --service，或用 --plan-file 导入已审阅方案")}
	}
	loaded, platform, b, err := o.changeSource(cmd)
	if err != nil {
		return err
	}
	if err := o.bindSource(cmd, &b, loaded.Firewall, platform); err != nil {
		return err
	}
	if doc != nil {
		if err := doc.CheckBinding(b); err != nil {
			return &usageError{fmt.Errorf("设备或配置来源与审批文件不一致：%w", err)}
		}
	}
	plan, err := o.proposedChange(cmd, in, loaded, platform, doc)
	if err != nil {
		return err
	}
	if !plan.Ready() {
		return o.reportDecision(cmd, plan, loaded.Firewall, verbosity)
	}
	if doc == nil {
		e, err := planfile.SealBoundContext(cmd.Context(), loaded.Firewall, platform, plan, change.Meta{Created: o.deps.Now().UTC(), Ticket: plan.Intent.Name}, loaded.Config.HAEnabled, b)
		if err != nil {
			return err
		}
		raw, err := json.Marshal(e)
		if err != nil {
			return err
		}
		doc, err = planfile.Decode(raw)
		if err != nil {
			return err
		}
	}
	if err := o.bindJournal(cmd); err != nil {
		return err
	}
	if err := o.journals.StorePlan(cmd.Context(), doc, b, loaded.Config); err != nil {
		return err
	}
	if err := o.indexChange(cmd, b.Environment, root, string(doc.Digest()), "", ""); err != nil {
		return err
	}
	if !o.json {
		out := &printer{w: cmd.OutOrStdout()}
		printProposal(out, plan, loaded.Firewall, verbosity)
		if out.err != nil {
			return out.err
		}
	}
	if path != "" {
		stored, err := filestore.LoadPlan(cmd.Context(), root, string(doc.Digest()))
		if err != nil {
			return err
		}
		b = stored.Binding
	}
	return o.printPlan(cmd, doc, b, verbosity)
}

func (o *options) reportDecision(cmd *cobra.Command, plan *design.Plan, fw *firemon.Firewall, verbosity int) error {
	var err error
	if o.json {
		err = o.writeReadResult(cmd, struct {
			*design.Plan
			EvaluationMode string `json:"evaluation_mode"`
		}{plan, evaluationMode(plan.Intent.Strict)})
	} else {
		out := &printer{w: cmd.OutOrStdout()}
		printProposal(out, plan, fw, verbosity)
		err = out.err
	}
	if err != nil {
		return err
	}
	if plan.Status != design.StatusNoChange || !plan.Verified || len(plan.Unknown) != 0 || len(plan.Conflicts) != 0 {
		return errUndecided
	}
	return nil
}

func (o *options) bindSource(cmd *cobra.Command, b *planfile.Binding, fw *firemon.Firewall, platform bootstrap.Platform) error {
	b.TimeZoneFallback = fw.TimeZoneFallback()
	b.TimeZone, b.ServiceOverrides, b.SSHPort = fw.Location().String(), platform.ServiceOverrides, cmp.Or(o.device.port, 22)
	if b.Environment != "" {
		layout := o.deps.layout()
		profile, err := layout.ReadEnvironment(cmd.Context(), b.Environment, "")
		// A portable baseline can be reviewed before an execution environment
		// exists. Its explicit SSH port (or 22) is still sealed in the artifact.
		if b.Snapshot != "" && errors.Is(err, os.ErrNotExist) {
			return nil
		}

		if err != nil {
			return err
		}
		if profile == nil {
			return errors.New("缺少源设备环境")
		}
		b.SSHPort = cmp.Or(profile.SSH.Port, 22)
		if cmd.Flags().Changed("port") && o.device.port != b.SSHPort {
			return &usageError{errors.New("SSH 端口与设备环境不同")}
		}
	}
	return nil
}

func checkScope(cmd *cobra.Command, doc *planfile.Document) error {
	expected := doc.ScopeDigest()
	if expected == "" && cmd.Flags().Changed("confirm-scope") {
		return &usageError{errors.New("完整方案不接受 --confirm-scope")}
	}
	if string(expected) != stringFlag(cmd, "confirm-scope") {
		return &usageError{errors.New("整单待复核，请用 change --show 核对已验证范围并用 --confirm-scope 单独确认范围摘要")}
	}
	return nil
}
