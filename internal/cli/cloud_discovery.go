package cli

import (
	"fmt"
	"net/netip"
	"strings"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/firemon/intake"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/firemon/traffic"
	cloud "github.com/gatework/firemon/vendors/aliyuncloudfw"
)

// discoverCloudSearch selects a policy scope from observed assets. A matching
// ACL rule alone supplies no evidence that a packet traverses that firewall.
func (o *options) discoverCloudSearch(cmd *cobra.Command, f checkFlags) (bool, error) {
	if o.inventoryFile == "" {
		return false, nil
	}
	inv := o.topology
	if inv == nil {
		var err error
		inv, err = yamlfile.Load(o.inventoryFile)
		if err != nil {
			return true, &usageError{err}
		}
	}
	if len(inv.CloudTargets) == 0 {
		return false, nil
	}
	if f.file != "" {
		return true, o.discoveryReview(cmd, []string{"批量申请可能跨越不同云策略表，需要逐单核对经过的网络边界。"})
	}
	req, err := intake.Parse(f.src, f.dst, f.service, intake.Options{})
	if err != nil {
		return true, &usageError{err}
	}
	if len(req.Applications)+len(req.DstDomains) > 0 {
		return true, o.discoveryReview(cmd, []string{"自动定位云边界需要具体地址和协议端口。"})
	}
	selected, reasons := o.cloudCandidates(cmd, inv.CloudTargets, req)
	if len(reasons) > 0 {
		return true, o.discoveryReview(cmd, reasons)
	}
	if len(selected) > 1 {
		names := make([]string, 0, len(selected))
		for _, s := range selected {
			names = append(names, s.Target.ID)
		}
		return true, o.discoveryReview(cmd, []string{"多张策略表覆盖请求，需核对先后顺序与转换后的流量：" + strings.Join(names, "、")})
	}
	if len(selected) == 0 {
		return true, o.discoveryReview(cmd, []string{"已登记云策略表的观测未能定位整条请求，请核对云端资产、流量方向及经过的设备。"})
	}
	if o.file == "" && (len(inv.Firewalls) > 0 || o.profile != nil || o.fixedSet != nil || o.device.host != "") {
		return true, o.discoveryReview(cmd, []string{"云策略表 " + selected[0].Target.ID + " 覆盖请求，但拓扑还包含物理设备。请核对路径，并通过 --device-config 指定实际经过的设备配置。"})
	}
	o.discoveredCloud = &selected[0]
	defer func() { o.discoveredCloud = nil }()
	if o.file != "" {
		return true, o.hybridSearch(cmd, f)
	}
	return true, o.cloudAccess(cmd)
}

func (o *options) discoveryReview(cmd *cobra.Command, reasons []string) error {
	if o.json {
		if err := writeJSON(cmd, map[string]any{"verdict": "indeterminate", "reasons": reasons}); err != nil {
			return err
		}
	} else {
		if _, err := fmt.Fprintf(cmd.OutOrStdout(), "访问路径需确认\n  %s\n", strings.Join(reasons, "\n  ")); err != nil {
			return err
		}
	}
	return errUndecided
}

func (o *options) cloudCandidates(cmd *cobra.Command, targets []cloud.Target, req intake.Request) ([]cloud.Snapshot, []string) {
	var selected []cloud.Snapshot
	var reasons []string
	for _, t := range targets {
		family := traffic.AnyIPv4()
		if t.IPVersion == "6" {
			family = traffic.AnyIPv6()
		}
		if !family.Overlaps(req.Src) || !family.Overlaps(req.Dst) {
			continue
		}
		s, err := o.discoveryRead(cmd, t)
		if err != nil {
			reasons = append(reasons, fmt.Sprintf("%s 的策略表观测不可用：%v", t.ID, err))
			continue
		}
		match, reason := cloudOwnsRequest(s, req)
		if reason != "" {
			reasons = append(reasons, t.ID+"："+reason)
			continue
		}
		if match {
			selected = append(selected, s)
		}
	}
	return selected, reasons
}

func (o *options) discoveryRead(cmd *cobra.Command, t cloud.Target) (cloud.Snapshot, error) {
	ctx := cmd.Context()
	if o.snapshotID != "" {
		return workflow.LoadFixedCloudSnapshot(ctx, o.cloudJournal(cmd), t, o.snapshotID)
	}
	if o.read.Offline || o.file != "" {
		return workflow.LoadCloudSnapshot(ctx, o.cloudJournal(cmd), t)
	}
	o.cloudTarget = t.ID
	defer func() { o.cloudTarget = "" }()
	return o.cloudRead(cmd)
}

// cloudOwnsRequest separates a complete directional asset observation from a
// possible handoff. A VPC CIDR or SNAT source is insufficient on its own to
// choose that router or gateway for the requested destination.
func cloudOwnsRequest(s cloud.Snapshot, req intake.Request) (bool, string) {
	if !s.Complete || s.ObservedAt.IsZero() {
		return false, "缺少带采集时间的完整观测。"
	}
	need := req.Src
	if s.Target.Boundary == "internet" && s.Target.Direction == "in" {
		need = req.Dst
	}
	assets, reason := cloudBoundaryAssets(s)
	if reason != "" {
		return false, reason
	}
	if s.Target.Boundary != "internet" {
		if s.Target.Boundary == "vpc" {
			need = need.Union(req.Dst)
		}
		if assets.IsEmpty() {
			return false, "缺少可关联网段的防护或引流回执，请核对云端路由。"
		}
		if assets.Overlaps(need) {
			return false, "受保护网段与请求相交，需核对该连接是否经此网关或 VPC 引流策略转发。"
		}
		return false, ""
	}
	if s.ProtectedInternetAddresses().ContainsSet(need) {
		return true, ""
	}
	if assets.Overlaps(need) {
		return false, "防护资产仅覆盖部分地址或防护状态不确定。"
	}
	return false, ""
}

func cloudBoundaryAssets(s cloud.Snapshot) (traffic.AddressSet, string) {
	var prefixes []netip.Prefix
	assets := make(map[string]bool)
	for _, p := range s.Protection {
		if p.Region != s.Target.Region || (s.Target.Boundary == "internet" && p.Address == "") {
			return traffic.AddressSet{}, "防护回执缺少目标地域或公网地址绑定。"
		}
		if p.ResourceID == "" && s.Target.Boundary != "internet" {
			return traffic.AddressSet{}, "防护回执未标明边界实例。"
		}
		assets[p.ResourceID] = assets[p.ResourceID] || p.Address != ""
		if p.Address == "" {
			continue
		}
		set, err := traffic.ParseAddressSet(p.Address)
		if err != nil || set.IsEmpty() {
			return traffic.AddressSet{}, "防护回执中含无法判定的资产地址。"
		}
		if s.Target.Boundary == "internet" {
			if _, single := set.Single(); !single {
				return traffic.AddressSet{}, "互联网防护回执未提供单一公网地址。"
			}
		}
		prefixes = append(prefixes, set.Prefixes()...)
	}
	if s.Target.Boundary != "internet" {
		for _, located := range assets {
			if !located {
				return traffic.AddressSet{}, "部分防护实例缺少引流网段，需核对路由。"
			}
		}
	}
	return traffic.NewAddressSet(prefixes...), ""
}
