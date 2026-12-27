package cli

import (
	"context"
	"errors"
	"net/netip"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/configuration"
	"github.com/gatework/firemon/inventory"
	ncli "github.com/gatework/netops/v2/cli"
	"github.com/gatework/netops/v2/cli/cachecmd"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/store/snapshot"
	"github.com/gatework/netops/v2/term"
)

// acquisitionScope binds the configured zones and HA role to each physical ID
// before its configuration is archived. Only these interpretation inputs leave
// the CLI, independently of credential/profile settings.
func (o *options) acquisitionScope(ctx context.Context, devices []device.Device) (configuration.Scope, error) {
	var scope configuration.Scope
	entries, err := o.topologyEntries(ctx)
	if err != nil {
		return scope, err
	}
	identities := make([]memberIdentity, len(devices))
	for i, d := range devices {
		identities[i] = memberIdentity{name: d.ID, hostname: d.Name, host: d.Mgmt.String()}
	}
	bindings, err := matchTopologyMembers(identities, entries)
	if err != nil {
		return scope, err
	}
	for i, d := range devices {
		scope.Targets = append(scope.Targets, configuration.Target{Device: d, Topology: bindings[i], TimeZone: o.timezone, PreferDeviceTimeZone: o.timezoneDefault, Services: o.bookInput})
	}
	if o.topology != nil {
		scope.IgnoreOwnershipRoutes = o.topology.IgnoreOwnershipRoutes
		scope.ExcludeRouteOwnership = o.topology.ExcludeRouteOwnership
	}
	return scope, nil
}

func (o *options) importConfiguration(cmd *cobra.Command, args []string) error {
	s, err := o.cacheScope(cmd)
	if err != nil {
		return err
	}
	preview, _ := cmd.Flags().GetBool("dry-run")
	dirs, err := snapshot.List(args[0])
	if err != nil {
		return err
	}
	if len(dirs) > 0 {
		return s.Import(cmd, args[0], preview)
	}
	if s.Members.Len() == 0 {
		return &usageError{errors.New("设备清单中没有符合选择条件的防火墙")}
	}
	scope, err := o.acquisitionScope(cmd.Context(), s.Members.All())
	if err != nil {
		return err
	}
	repo := configuration.Archive{Environment: s.Profile.Name, CacheDir: s.Profile.CacheDir, Now: o.deps.Now}
	fixed, err := repo.Import(cmd.Context(), configuration.ImportRequest{Directory: args[0], Scope: scope, DryRun: preview})
	if err != nil {
		return err
	}
	updated, err := repo.UpdateCache(cmd.Context(), fixed, preview)
	report := struct {
		Environment string              `json:"environment"`
		Kind        string              `json:"kind"`
		Snapshot    string              `json:"snapshot"`
		Members     []snapshot.Member   `json:"members"`
		Devices     int                 `json:"devices"`
		Updated     int                 `json:"updated"`
		Skipped     []netip.Addr        `json:"skipped,omitempty"`
		Gaps        []configuration.Gap `json:"gaps,omitempty"`
		DryRun      bool                `json:"dry_run"`
	}{Environment: fixed.Environment, Kind: "configuration", Snapshot: fixed.ID, Updated: updated, Gaps: fixed.Gaps, DryRun: preview, Skipped: fixed.Skipped}
	for _, m := range fixed.Members {
		report.Members = append(report.Members, m.Member)
		if m.Reason != "not_in_source" {
			report.Devices++
		}
	}
	var outputErr error
	if o.json {
		outputErr = ncli.WriteCommandResult(cmd, report, nil)
	} else {
		action := "已更新"
		if preview {
			action = "预计更新"
		}
		outputErr = term.Printf(cmd.OutOrStdout(), "环境 %s，快照 %s，读取 %d 台，%s %d 台，跳过 %d 台\n", report.Environment, report.Snapshot, report.Devices, action, updated, len(report.Skipped))
	}
	if err != nil || len(fixed.Gaps) > 0 {
		return errors.Join(cachecmd.ErrPartial, err, outputErr)
	}
	return outputErr
}

type checkedConfiguration struct {
	snapshot.Member
	Name             string                  `json:"firewall"`
	Cluster          string                  `json:"cluster,omitempty"`
	Role             string                  `json:"role,omitempty"`
	ObservedHA       inventory.HAObservation `json:"ha_observation,omitzero"`
	HAIssue          string                  `json:"ha_issue,omitempty"`
	DNSIssue         string                  `json:"device_dns_issue,omitempty"`
	Integrity        string                  `json:"integrity"`
	Fingerprint      string                  `json:"fingerprint,omitempty"`
	TimeZone         string                  `json:"timezone,omitempty"`
	TimeZoneFallback bool                    `json:"time_zone_fallback,omitempty"`
}

func (o *options) showConfigurationSet(cmd *cobra.Command, args []string, shared func(*cobra.Command, []string) error) error {
	s, err := o.cacheScope(cmd)
	if err != nil {
		return err
	}
	source, err := snapshot.OpenSet(cmd.Context(), s.Profile.CacheDir, args[0])
	if err != nil {
		return err
	}
	if source.Manifest.Kind != "configuration" {
		return shared(cmd, args)
	}
	fixed, err := (configuration.Archive{CacheDir: s.Profile.CacheDir, Environment: s.Profile.Name}).OpenSnapshotSet(cmd.Context(), args[0])
	if err != nil {
		return err
	}
	doc := struct {
		snapshot.Manifest
		ID           string                 `json:"snapshot_id"`
		Origin       string                 `json:"origin"`
		ModelVersion int                    `json:"model_version,omitempty"`
		ImportedAt   time.Time              `json:"imported_at,omitzero"`
		Members      []checkedConfiguration `json:"members"`
		Gaps         []configuration.Gap    `json:"gaps,omitempty"`
	}{Manifest: source.Manifest, ID: fixed.ID, Origin: fixed.Origin, ModelVersion: fixed.ModelVersion, ImportedAt: fixed.ImportedAt, Gaps: fixed.Gaps}
	table := term.NewTable("设备", "地址", "状态", "集群", "登记角色", "观测角色", "原文校验")
	for _, m := range fixed.Members {
		row := checkedConfiguration{Member: m.Member, Name: m.Topology.Name, Cluster: m.Topology.Cluster, Role: m.Topology.Role, ObservedHA: m.Evidence.HA, HAIssue: m.HAIssue, DNSIssue: m.DNSIssue, Integrity: "unavailable"}
		if m.Raw != "" {
			row.Integrity = "verified"
		}
		if m.Config != nil {
			row.TimeZone, row.TimeZoneFallback = m.Config.TimeZone, m.Config.TimeZoneFallback
			row.Fingerprint = m.Firewall.Fingerprint()
		}
		doc.Members = append(doc.Members, row)
		observed := ""
		if row.ObservedHA.Valid() {
			observed = string(row.ObservedHA.Role)
		}
		table.Add(m.Device.ID, m.Device.Mgmt.String(), m.Status, row.Cluster, row.Role, observed, row.Integrity)
	}
	if o.json {
		return ncli.WriteCommandResult(cmd, doc, nil)
	}
	_, err = table.Render(cmd.OutOrStdout(), 0)
	return err
}
