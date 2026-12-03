package cli

import (
	"cmp"
	"context"
	"fmt"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/adapter/yamlfile"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/evidence"
	"github.com/gatework/netops/store/archive"
	"github.com/gatework/netops/store/backup"
)

// archivedFirewallMembers reads a single NetOps backup for the members of the
// configured FireMon topology. Other devices in that batch are outside the query.
func (o *options) archivedFirewallMembers(cmd *cobra.Command) ([]backupMember, error) {
	topology, err := o.topologyEntries()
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
	records, err := topologyBackups(topology, dir.Records())
	if err != nil {
		return nil, err
	}
	sel, filter, err := o.firewallSelection()
	if err != nil {
		return nil, err
	}
	verified := dir.Verification()
	batch := filepath.Base(dir.Root())
	var members []backupMember
	for _, r := range records {
		d := r.Device()
		if !sel.Match(d) || !filter.Match(d) {
			continue
		}
		m, row, err := o.readArchivedFirewall(cmd.Context(), verified, r, batch)
		if err != nil {
			return nil, err
		}
		members = append(members, m)
		o.fleetEvidence = append(o.fleetEvidence, row)
	}
	if len(members) == 0 {
		return nil, &usageError{fmt.Errorf("本地配置备份中没有符合选择条件的拓扑防火墙")}
	}
	if !o.json {
		fmt.Fprintf(cmd.ErrOrStderr(), "配置依据：本地 NetOps 备份 %s，%d 台防火墙。\n", batch, len(members))
	}
	return members, nil
}

func topologyBackups(topology []yamlfile.Firewall, records []backup.Record) ([]backup.Record, error) {
	identities := make([]backupMember, len(records))
	for i, r := range records {
		identities[i] = backupMember{name: cmp.Or(r.Name, r.Device().ID), host: r.Host.String()}
	}
	bindings, err := matchBackupMembers(identities, topology)
	if err != nil {
		return nil, err
	}
	byName := make(map[string]backup.Record, len(bindings))
	for i, f := range bindings {
		byName[f.Name] = records[i]
	}
	selected := make([]backup.Record, 0, len(topology))
	for _, f := range topology {
		record, found := byName[f.Name]
		if !found {
			return nil, fmt.Errorf("本地 NetOps 备份缺少拓扑成员 %s，请核对设备名称或管理地址", f.Name)
		}
		if _, supported := netconnector.FirewallVendor(record.Device().Platform); !supported {
			return nil, fmt.Errorf("拓扑成员 %s 的备份缺少受支持的防火墙平台", f.Name)
		}
		selected = append(selected, record)
	}
	return selected, nil
}

func (o *options) readArchivedFirewall(ctx context.Context, v *backup.Verification, r backup.Record, batch string) (backupMember, readEvidence, error) {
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
	row.Observation = archive.Observation{Cached: true, Digest: evidence.Digest(checked.Digest)}
	if checked.TimeBasis == "observation" {
		row.RecordedAt = checked.CapturedAt
	} else {
		row.BatchGeneratedAt = checked.CapturedAt
	}
	obs := row.Observation
	obs.Text = body
	loaded, p, err := reader.parseObservation(ctx, p, obs, &row)
	if err != nil {
		return backupMember{}, row, err
	}
	loaded.Evidence.File = r.File
	return backupMember{name: cmp.Or(d.Name, d.ID), host: reader.device.host, loaded: loaded, platform: p, ha: loaded.Config.HAEnabled}, row, nil
}
