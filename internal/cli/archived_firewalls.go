package cli

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"path/filepath"

	"github.com/gatework/netops/v2/device"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/store/archive"
	"github.com/gatework/netops/v2/store/backup"
)

// archivedFirewallMembers reads a single NetOps backup for the members of the
// configured FireMon topology. Other devices in that batch are outside the query.
func (o *options) archivedFirewallMembers(cmd *cobra.Command) ([]backupMember, error) {
	topology, err := o.topologyEntries(cmd.Context())
	if err != nil || len(topology) == 0 {
		return nil, err
	}
	path, err := latestNetOpsBackup(cmd.Context(), o.deps.layout())
	if err != nil || path == "" {
		return nil, err
	}
	dir, err := backup.Open(cmd.Context(), path)
	if err != nil {
		return nil, err
	}
	batchRecords := dir.Records()
	if isFleetLookup(cmd) {
		devices := make([]device.Device, len(batchRecords))
		for i, record := range batchRecords {
			devices[i] = record.Device()
		}
		topology, err = o.policyMembers(topology, devices)
		if err != nil {
			return nil, err
		}
	}
	records, missing, err := topologyBackups(topology, batchRecords)
	if err != nil {
		return nil, err
	}
	sel, filter, err := o.firewallSelection()
	if err != nil {
		return nil, err
	}
	verified := dir.Verification()
	batch := filepath.Base(dir.Root())
	members := make([]backupMember, 0, len(records))
	for _, fw := range missing {
		host, _ := netip.ParseAddr(fw.Host)
		d := device.Device{ID: fw.Name, Name: fw.Name, Mgmt: host}
		if sel.MayMatchKnown(d) && !sel.Excludes(d) && (!filter.Host.IsValid() || filter.Host == host) {
			o.missingConfigs = append(o.missingConfigs, fw.Name)
			o.fleetEvidence = append(o.fleetEvidence, readEvidence{Device: fw.Name, BackupBatch: batch, Source: cache.SourceUnavailable})
		}
	}
	for _, r := range records {
		d := r.Device()
		if !sel.Match(d) || !filter.Match(d) {
			continue
		}
		if r.Status == backup.StatusMissing {
			o.missingConfigs = append(o.missingConfigs, d.ID)
			o.fleetEvidence = append(o.fleetEvidence, readEvidence{identity: d, Device: d.ID, View: d.Labels["view"], BackupBatch: batch, Source: cache.SourceUnavailable})
			continue
		}
		m, row, err := o.readArchivedFirewall(cmd.Context(), verified, r, batch, cmd.Name() == "objects")
		if err != nil {
			return nil, err
		}
		members = append(members, m)
		o.fleetEvidence = append(o.fleetEvidence, row)
	}
	if len(members) == 0 && len(o.missingConfigs) == 0 && len(o.policyGaps) == 0 {
		return nil, &usageError{fmt.Errorf("本地配置备份中没有符合选择条件的拓扑防火墙")}
	}
	if !o.json {
		fmt.Fprintf(cmd.ErrOrStderr(), "配置依据：本地 NetOps 备份 %s，%d 台防火墙。\n", batch, len(members))
	}
	return members, nil
}

func topologyBackups(topology []yamlfile.Firewall, records []backup.Record) ([]backup.Record, []yamlfile.Firewall, error) {
	identities := make([]backupMember, len(records))
	for i, r := range records {
		identities[i] = backupMember{name: cmp.Or(r.Name, r.Device().ID), host: r.Host.String()}
	}
	bindings, err := matchBackupMembers(identities, topology)
	if err != nil {
		return nil, nil, err
	}
	byName := make(map[string]backup.Record, len(bindings))
	for i, f := range bindings {
		byName[f.Name] = records[i]
	}
	var absent []yamlfile.Firewall
	selected := make([]backup.Record, 0, len(topology))
	for _, f := range topology {
		record, found := byName[f.Name]
		if !found {
			absent = append(absent, f)
			continue
		}
		if _, supported := netconnector.FirewallVendor(record.Device().Platform); !supported {
			return nil, nil, fmt.Errorf("拓扑成员 %s 的备份缺少受支持的防火墙平台", f.Name)
		}
		selected = append(selected, record)
	}
	return selected, absent, nil
}

func (o *options) readArchivedFirewall(ctx context.Context, v *backup.Verification, r backup.Record, batch string, objects bool) (backupMember, readEvidence, error) {
	d := r.Device()
	row := readEvidence{identity: d, Device: d.ID, View: d.Labels["view"], Source: cache.SourceStored, BackupBatch: batch}
	if r.Status != backup.StatusAvailable || !evidence.Digest(r.Digest).Valid() {
		return backupMember{}, row, fmt.Errorf("本地备份 %s 缺少 %s 可核验的配置（%s）", batch, d.Label(), r.Status)
	}
	body, checked, err := v.Read(ctx, d.Mgmt)
	if err != nil {
		return backupMember{}, row, fmt.Errorf("核对 %s 的备份配置：%w", d.Label(), err)
	}
	if checked.Status != backup.StatusAvailable || (checked.TimeBasis != "observation" && checked.TimeBasis != "batch_generated") || checked.CapturedAt.IsZero() {
		return backupMember{}, row, fmt.Errorf("设备 %s 的备份缺少有效的采集记录", d.Label())
	}
	reader := *o
	reader.read.Offline = true
	reader.device.host = d.Mgmt.String()
	vendor, _ := netconnector.FirewallVendor(d.Platform)
	reader.vendor = vendor.String()
	p, err := reader.platform(ctx)
	if err != nil {
		return backupMember{}, row, err
	}
	row.TimeBasis = checked.TimeBasis
	row.Observation.Observation = archive.Observation{Cached: true, Digest: evidence.Digest(checked.Digest)}
	if checked.TimeBasis == "observation" {
		row.RecordedAt = checked.CapturedAt
	} else {
		row.BatchGeneratedAt = checked.CapturedAt
	}
	obs := row.Observation.Observation
	obs.Text = body
	loaded, p, err := reader.parseObservation(ctx, p, obs, &row)
	m := backupMember{name: cmp.Or(d.Name, d.ID), host: reader.device.host, platform: p, view: d.Labels["view"], observation: checked.Digest}
	if err != nil && objects && ctx.Err() == nil {
		m.views, err = p.ParseViewsContext(ctx, body)
		if err == nil {
			row.Failure = ""
			return m, row, nil
		}
	}
	if err != nil {
		return backupMember{}, row, err
	}
	loaded.Evidence.File = r.File
	m.loaded, m.ha = loaded, loaded.Config.HAEnabled
	return m, row, nil
}
