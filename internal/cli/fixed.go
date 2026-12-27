package cli

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/configuration"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/snapshot"
)

// fixedMembers resolves selectors against the identities recorded by the import.
func (o *options) fixedMembers() ([]snapshot.Member, error) {
	sel, filter, err := o.firewallSelection()
	if err != nil {
		return nil, err
	}
	var rows []snapshot.Member
	for _, row := range o.fixedSet.Manifest.Members {
		alias := row.Device.Name
		if m, ok := o.pinned.MemberByHost(row.Device.Mgmt); ok {
			alias = m.Topology.Name
		}
		if filter.Match(row.Device) && sel.MatchNames(row.Device, alias) {
			rows = append(rows, row)
		}
	}
	if len(rows) == 0 {
		return nil, &usageError{errors.New("快照中没有匹配的防火墙")}
	}
	return rows, nil
}

func readFixedMember(ctx context.Context, host netip.Addr, m *configuration.Member) (workflow.Loaded, bootstrap.Platform, error) {
	if err := ctx.Err(); err != nil {
		return workflow.Loaded{}, bootstrap.Platform{}, err
	}
	if m.Config == nil {
		return workflow.Loaded{}, bootstrap.Platform{}, fmt.Errorf("快照缺少 %s 可解析的配置", host)
	}
	return workflow.Loaded{Raw: m.Raw, Host: m.Device.Mgmt.String(), Config: m.Config, Firewall: m.Firewall, Evidence: m.Evidence, DeviceDNS: m.DeviceDNS}, m.Platform, nil
}

func (o *options) loadFixed(ctx context.Context) (workflow.Loaded, bootstrap.Platform, device.Device, error) {
	var loaded workflow.Loaded
	var p bootstrap.Platform
	var d device.Device
	rows, err := o.fixedMembers()
	if err != nil {
		return loaded, p, d, err
	}
	if len(rows) != 1 {
		return loaded, p, d, &usageError{errors.New("匹配多台防火墙，请用 --select 或 --host 选择一台")}
	}
	m := rows[0]
	pinned, _ := o.pinned.MemberByHost(m.Device.Mgmt)
	loaded, p, err = readFixedMember(ctx, m.Device.Mgmt, &pinned)
	if err == nil {
		d = m.Device
		row := fixedEvidence(o.fixedSet, m, loaded)
		o.evidence = &row
		o.device.host = d.Mgmt.String()
		v, _ := netconnector.FirewallVendor(d.Platform)
		o.vendor = v.String()
	}
	return loaded, p, d, err
}

func fixedEvidence(set *snapshot.Set, m snapshot.Member, loaded workflow.Loaded) readEvidence {
	row := readEvidence{identity: m.Device, Device: m.Device.ID, Environment: set.Manifest.Environment, View: m.Device.Labels["view"], Source: cache.SourceStored, ModelFingerprint: loaded.Firewall.Fingerprint()}
	row.Digest, row.RecordedAt, row.Cached = m.Digest, m.ObservedAt, true
	row.TimeBasis = m.TimeBasis
	row.HA = loaded.Evidence.HA
	return row
}
