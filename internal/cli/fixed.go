package cli

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/store/archive"
	"github.com/gatework/netops/store/snapshot"
)

// fixedMembers resolves selectors against the identities recorded by the import.
func (o *options) fixedMembers() ([]snapshot.Member, error) {
	sel, filter, err := o.firewallSelection()
	if err != nil {
		return nil, err
	}
	var rows []snapshot.Member
	for _, row := range o.fixedSet.Manifest.Members {
		if filter.Match(row.Device) && sel.Match(row.Device) {
			rows = append(rows, row)
		}
	}
	if len(rows) == 0 {
		return nil, &usageError{errors.New("快照中没有匹配的防火墙")}
	}
	return rows, nil
}

func (o *options) readMember(ctx context.Context, host netip.Addr) (workflow.Loaded, bootstrap.Platform, error) {
	raw, m, err := o.fixedSet.ReadConfig(ctx, host)
	if err != nil {
		return workflow.Loaded{}, bootstrap.Platform{}, err
	}
	var loaded workflow.Loaded
	var p bootstrap.Platform
	v, _ := netconnector.FirewallVendor(m.Device.Platform)
	book, err := o.serviceBook()
	if err != nil {
		return loaded, p, err
	}
	p, err = platformFor(v, o.timezone, book)
	if err != nil {
		return loaded, p, err
	}
	reader := *o
	reader.device.host = m.Device.Mgmt.String()
	obs := archive.Observation{Text: raw, RecordedAt: m.ObservedAt, Cached: true}
	row := readEvidence{Observation: obs, Device: m.Device.ID, Environment: o.fixedSet.Manifest.Environment}
	row.Text = ""
	loaded, p, err = reader.parseObservation(ctx, p, obs, &row)
	if err == nil {
		loaded.Evidence.Source = "snapshot"
		loaded.Evidence.SnapshotID = o.fixedSet.ID
		if m.TimeBasis != "observation" {
			loaded.Evidence.CollectedAt = time.Time{}
		}
	}
	return loaded, p, err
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
	loaded, p, err = o.readMember(ctx, m.Device.Mgmt)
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
	return row
}
