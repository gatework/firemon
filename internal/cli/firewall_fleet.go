package cli

import (
	"context"
	"fmt"
	"net/netip"
	"slices"

	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/netops/v2/device"
)

type firewallTarget struct {
	device device.Device
	name   string // member name used by the topology and policy reports
}

// openFirewallFleet resolves every target before a credential or SSH session is opened.
func (o *options) openFirewallFleet(ctx context.Context, useTopology, primaryOnly bool) (configurationReader, []firewallTarget, error) {
	return o.resolveFirewallFleet(ctx, useTopology, primaryOnly, false)
}

func (o *options) resolveFirewallFleet(ctx context.Context, useTopology, primaryOnly, preview bool) (configurationReader, []firewallTarget, error) {
	sel, filter, err := o.firewallSelection()
	if err != nil {
		return nil, nil, err
	}
	configs, err := netconnector.OpenRoleConfigurations(ctx, o.deps.layout(), *o.fleetProfile())
	if err != nil {
		return nil, nil, err
	}
	devices := configs.Inventory().All()
	entries, err := o.fleetTopology(ctx, devices, useTopology, primaryOnly)
	if err != nil {
		return nil, nil, err
	}
	if len(entries) == 0 && len(o.policyGaps) > 0 {
		if err := o.rememberRoster(nil, devices); err != nil {
			return nil, nil, &usageError{err}
		}
		return configs, nil, nil
	}
	var bindings map[int]yamlfile.Firewall
	if useTopology || len(entries) > 0 {
		bindings, err = bindTopologyDevices(devices, entries)
		if err != nil {
			return nil, nil, &usageError{err}
		}
	}
	var targets []firewallTarget
	for i, d := range devices {
		name := d.ID
		if bindings != nil {
			fw, ok := bindings[i]
			if !ok {
				continue
			}
			name = fw.Name
		}
		if filter.Match(d) && sel.MatchNames(d, name) {
			targets = append(targets, firewallTarget{device: d, name: name})
		}
	}
	if !preview && len(targets) == 0 && len(o.policyGaps) == 0 {
		return nil, nil, &usageError{fmt.Errorf("设备清单中没有符合选择条件的防火墙，请核对 --select、--exclude 和设备平台")}
	}
	if err := o.rememberRoster(targets, devices); err != nil {
		return nil, nil, &usageError{err}
	}
	return configs, targets, nil
}

func (o *options) fleetTopology(ctx context.Context, devices []device.Device, useTopology, primaryOnly bool) ([]yamlfile.Firewall, error) {
	if !useTopology && !primaryOnly {
		return nil, nil
	}
	entries, err := o.topologyEntries(ctx)
	if err != nil || len(entries) == 0 || !primaryOnly || o.read.Live {
		return entries, err
	}
	return o.policyMembers(entries, devices)
}

func (o *options) rememberRoster(targets []firewallTarget, devices []device.Device) error {
	if o.topology == nil {
		return nil
	}
	cluster := map[string]string{}
	for _, f := range o.topology.Firewalls {
		cluster[f.Name] = f.Membership().ClusterName()
	}
	selected := map[string]bool{}
	for _, t := range targets {
		selected[cluster[t.name]] = true
	}
	for _, gap := range o.policyGaps {
		selected[gap.ClusterID] = true
	}
	bindings, err := topologyDeviceBindings(devices, o.topology.Firewalls)
	if err != nil {
		return err
	}
	physical := map[string]device.Device{}
	for i, f := range bindings {
		physical[f.Name] = devices[i]
	}
	o.expectedMembers = nil
	o.expectedDevices = nil
	for _, f := range o.topology.Firewalls {
		m := f.Membership()
		if selected[m.ClusterName()] {
			d := physical[f.Name]
			m.DeviceID, m.Host = d.ID, f.Host
			if d.Mgmt.IsValid() {
				m.Host = d.Mgmt.String()
				o.expectedDevices = append(o.expectedDevices, d)
			}
			o.expectedMembers = append(o.expectedMembers, m)
		}
	}
	return nil
}

func bindTopologyDevices(devices []device.Device, entries []yamlfile.Firewall) (map[int]yamlfile.Firewall, error) {
	if len(entries) == 0 {
		return nil, fmt.Errorf("拓扑中没有登记物理防火墙；采集云策略表请用 --cloud-target")
	}
	bindings, err := topologyDeviceBindings(devices, entries)
	if err != nil {
		return nil, err
	}
	found := make(map[string]string, len(bindings))
	for i, fw := range bindings {
		found[fw.Name] = devices[i].Platform
	}
	for _, fw := range entries {
		platform, ok := found[fw.Name]
		if !ok {
			return nil, fmt.Errorf("设备清单缺少拓扑防火墙 %s，请核对名称或管理地址", fw.Name)
		}
		if _, ok := netconnector.FirewallVendor(platform); !ok {
			return nil, fmt.Errorf("拓扑成员 %s 的平台 %q 不支持防火墙采集", fw.Name, platform)
		}
	}
	return bindings, nil
}

func topologyDeviceBindings(devices []device.Device, entries []yamlfile.Firewall) (map[int]yamlfile.Firewall, error) {
	ids := make([]memberIdentity, len(devices))
	for i, d := range devices {
		ids[i] = memberIdentity{name: d.ID, host: d.Mgmt.String(), hostname: d.Name}
	}
	return matchTopologyMembers(ids, entries)
}

// policyMembers selects sources before any device is read. A selected cluster
// without a primary contributes a coverage gap alongside the usable sources.
func (o *options) policyMembers(entries []yamlfile.Firewall, devices []device.Device) ([]yamlfile.Firewall, error) {
	file := yamlfile.File{Firewalls: entries}
	roster, err := file.Roster()
	if err != nil {
		return nil, err
	}
	var selected, unavailable []yamlfile.Firewall
	for _, fw := range entries {
		if roster.PolicyCandidate(fw.Name) {
			selected = append(selected, fw)
		} else if roster.Primary(fw.Membership().ClusterName()) == "" {
			unavailable = append(unavailable, fw)
		}
	}
	if len(unavailable) == 0 {
		return selected, nil
	}
	bindings, err := topologyDeviceBindings(devices, unavailable)
	if err != nil {
		return nil, err
	}
	byName := make(map[string]device.Device, len(bindings))
	for i, fw := range bindings {
		byName[fw.Name] = devices[i]
	}
	sel, filter, err := o.firewallSelection()
	if err != nil {
		return nil, err
	}
	for _, fw := range unavailable {
		if d, known := byName[fw.Name]; known {
			if !filter.Match(d) || !sel.MatchNames(d, fw.Name) {
				continue
			}
		} else {
			host, _ := netip.ParseAddr(fw.Host)
			d := device.Device{ID: fw.Name, Name: fw.Name, Mgmt: host}
			if !sel.MayMatchKnown(d) || sel.Excludes(d) || filter.Host.IsValid() && filter.Host != host {
				continue
			}
		}
		gap := inventory.CoverageGap{ClusterID: fw.Membership().ClusterName(), Reason: inventory.MissingActiveMember}
		if !slices.Contains(o.policyGaps, gap) {
			o.policyGaps = append(o.policyGaps, gap)
		}
	}
	return selected, nil
}

// checkPolicyTarget rejects a direct request addressed to a declared standby.
func (o *options) checkPolicyTarget(ctx context.Context, target memberIdentity) error {
	entries, err := o.topologyEntries(ctx)
	if err != nil || len(entries) == 0 {
		return err
	}
	members, err := matchTopologyMembers([]memberIdentity{target}, entries)
	if err != nil {
		return err
	}
	if fw, ok := members[0]; ok && fw.Role == "backup" {
		return &usageError{fmt.Errorf("目标 %s 是拓扑登记的备机，请选择主设备", fw.Name)}
	}
	return nil
}
