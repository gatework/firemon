package cli

import (
	"context"
	"fmt"

	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/netops/device"
)

type firewallTarget struct {
	device device.Device
	name   string // member name used by the topology and policy reports
}

// openFirewallFleet resolves every target before a credential or SSH session is opened.
func (o *options) openFirewallFleet(ctx context.Context, useTopology bool) (configurationReader, []firewallTarget, error) {
	sel, filter, err := o.firewallSelection()
	if err != nil {
		return nil, nil, err
	}
	configs, err := netconnector.OpenConfigurations(ctx, o.deps.layout(), *o.fleetProfile())
	if err != nil {
		return nil, nil, err
	}
	devices := configs.Inventory.All()
	var bindings map[int]yamlfile.Firewall
	if useTopology {
		entries, err := o.topologyEntries()
		if err != nil {
			return nil, nil, err
		}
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
	if len(targets) == 0 {
		return nil, nil, &usageError{fmt.Errorf("设备清单中没有符合选择条件的防火墙，请核对 --select、--exclude 和设备平台")}
	}
	return configs, targets, nil
}

func bindTopologyDevices(devices []device.Device, entries []yamlfile.Firewall) (map[int]yamlfile.Firewall, error) {
	if len(entries) == 0 {
		return nil, fmt.Errorf("拓扑中没有登记物理防火墙；采集云策略表请用 --cloud-target")
	}
	ids := make([]memberIdentity, len(devices))
	for i, d := range devices {
		ids[i] = memberIdentity{name: d.ID, host: d.Mgmt.String(), hostname: d.Name}
	}
	bindings, err := matchTopologyMembers(ids, entries)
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
