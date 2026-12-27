package cli

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/adapter/netconnector"
	"github.com/gatework/firemon/configuration"
	"github.com/gatework/firemon/deploy"
	"github.com/gatework/firemon/inventory"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/cli/cachecmd"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store/archive"

	"github.com/gatework/firemon/internal/bootstrap"
	"github.com/gatework/firemon/internal/workflow"
)

func newCacheCmd(o *options, group cachecmd.Factory) *cobra.Command {
	parent := group(o.cacheScope)
	if parent.Name() == "snapshot" {
		show, _, _ := parent.Find([]string{"show"})
		shared := show.RunE
		show.RunE = func(cmd *cobra.Command, args []string) error { return o.showConfigurationSet(cmd, args, shared) }
	}
	if parent.Name() == "cache" {
		imp, _, _ := parent.Find([]string{"import"})
		imp.RunE = o.importConfiguration
		imp.Flags().StringVar(&o.book, "predefined-service", "", "归档时采用的预定义服务表 JSON 文件")
		imp.Flags().StringVar(&o.timezone, "timezone", "", "归档时采用的 IANA 时区")
	}
	parent.PersistentFlags().StringVar(&o.read.Environment, "environment", "", "设备清单与缓存所属环境")
	parent.PersistentFlags().StringArrayVar(&o.read.Select, "select", nil, "设备选择器，可重复")
	parent.PersistentFlags().StringArrayVar(&o.read.Exclude, "exclude", nil, "排除设备")
	return parent
}

func (o *options) cacheScope(cmd *cobra.Command) (cachecmd.Scope, error) {
	if o.profile == nil {
		return cachecmd.Scope{}, &usageError{fmt.Errorf("请使用 --environment 指定设备环境")}
	}
	if cmd.Parent() != nil && cmd.Parent().Name() == "snapshot" {
		return cachecmd.Scope{Profile: *o.profile}, nil
	}
	sel, filter, err := o.firewallSelection()
	if err != nil {
		return cachecmd.Scope{}, err
	}
	return cachecmd.Open(cmd.Context(), *o.profile, sel, filter.Match)
}

func (o *options) firewallSelection() (device.Selector, netconnector.FirewallFilter, error) {
	var f netconnector.FirewallFilter
	sel, err := device.ParseSelection(o.read.Select, o.read.Exclude)
	if err != nil {
		return sel, f, &usageError{err}
	}
	if o.device.host != "" {
		f.Host, err = netip.ParseAddr(o.device.host)
		if err != nil {
			return sel, f, &usageError{err}
		}
	}
	if o.vendor != "" {
		f.Vendor, err = vendor("--vendor", o.vendor)
	}
	return sel, f, err
}

type readEvidence struct {
	configuration.Observation
	identity device.Device

	Device           string       `json:"device"`
	Environment      string       `json:"environment,omitempty"`
	BackupBatch      string       `json:"backup_batch,omitempty"`
	SnapshotDir      string       `json:"snapshot_dir,omitempty"`
	BatchGeneratedAt time.Time    `json:"batch_generated_at,omitzero"`
	View             string       `json:"view,omitempty"`
	Persistence      string       `json:"persistence,omitempty"`
	Source           cache.Source `json:"source"`
	ModelFingerprint string       `json:"model_fingerprint,omitempty"`
	Failure          failure.Code `json:"failure,omitempty"`
}

func (o *options) loadEnvironment(ctx context.Context) (workflow.Loaded, bootstrap.Platform, error) {
	var empty workflow.Loaded
	var p bootstrap.Platform
	env := o.deps.layout()
	configs, err := netconnector.OpenRoleConfigurations(ctx, env, *o.profile)
	if err != nil {
		return empty, p, err
	}
	sel, filter, err := o.firewallSelection()
	if err != nil {
		return empty, p, err
	}
	found, _, err := filter.Select(configs.Inventory(), sel)
	if err != nil {
		return empty, p, &usageError{err}
	}
	return o.loadDevice(ctx, configs, found)
}

type configurationReader interface {
	Read(ctx context.Context, d device.Device, mode cache.Mode) (archive.Observation, error)
}

func (o *options) loadDirect(ctx context.Context, p bootstrap.Platform, client *netconnector.Client) (workflow.Loaded, bootstrap.Platform, error) {
	obs, probes, err := client.RunningObservation(ctx, o.read.Live, o.deviceDNS)
	if err != nil {
		return workflow.Loaded{}, p, err
	}
	row := &readEvidence{identity: client.Device(), Device: client.Device().ID, Source: cache.SourceCollected}
	if err := row.bindRead(obs, client.Device(), o.deps.Now(), true); err != nil {
		return workflow.Loaded{}, p, &evidenceReadError{err, row}
	}
	loaded, p, err := o.parseObservation(ctx, p, obs, row)
	if err != nil {
		return workflow.Loaded{}, p, err
	}
	o.bindProbes(&loaded, p, probes, row)
	o.evidence = row
	return loaded, p, nil
}

func (row *readEvidence) bindRead(obs archive.Observation, member device.Device, now time.Time, live bool) error {
	row.Observation.Observation = obs
	defer func() { row.Text = "" }()
	if live || !obs.Cached {
		row.TimeBasis = "observation"
		if err := row.Validate(member, now); err != nil {
			row.Failure = failure.CodeUnconfirmed
			return err
		}
		return nil
	}
	if err := row.ValidateCached(member, now); err != nil {
		row.Failure = failure.CodeUnconfirmed
		return err
	}
	if recordedObservation(obs) {
		row.TimeBasis = "observation"
	} else {
		row.TimeBasis = "archive"
	}
	return nil
}

func recordedObservation(obs archive.Observation) bool {
	for _, dim := range obs.Receipt.Dimensions {
		if dim.Dimension == "configuration" && dim.Status.Complete() && dim.MatchesCommand("running-config") && dim.ObservedAt.Equal(obs.RecordedAt) && dim.Commands[0].Digest == obs.Digest {
			return true
		}
	}
	if obs.Attempt == nil || obs.Attempt.Failed() || obs.Attempt.Receipt == nil {
		return false
	}
	r := obs.Attempt.Receipt
	if r.DeviceKey() != obs.Receipt.DeviceKey() || r.Source != cache.SourceCollected || r.Failure != "" || r.CloseFailure != "" || r.StorageFailure != "" || !r.Stored {
		return false
	}
	for _, dim := range r.Dimensions {
		if dim.Dimension == "configuration" && dim.Status.Complete() && dim.Source == cache.SourceCollected && dim.ObservedAt.Equal(obs.RecordedAt) {
			return true
		}
	}
	return false
}

func (o *options) bindProbes(loaded *workflow.Loaded, p bootstrap.Platform, probes netconnector.SessionEvidence, row *readEvidence) {
	row.HA = inventory.HAObservation{Role: probes.Role, ObservedAt: probes.ObservedAt}
	row.HAIssue = string(probes.HAIssue)
	if o.deviceDNS {
		o.attachDeviceDNS(loaded, p, probes.DNS, row)
	}
	row.BindProbes(row.identity, loaded.Firewall, o.deps.Now())
	if loaded.Config != nil && loaded.Config.HAEnabled && !row.HA.Valid() && row.HAIssue == "" && !row.Cached {
		row.HAIssue = "unconfirmed_ha_role"
	}
	loaded.Evidence.HA = row.HA
	if row.DeviceDNS == nil {
		loaded.DeviceDNS = nil
	}
}

func (o *options) loadDevice(ctx context.Context, configs configurationReader, found device.Device) (workflow.Loaded, bootstrap.Platform, error) {
	return o.loadConfiguration(ctx, configs, found, false)
}

func (o *options) loadConfiguration(ctx context.Context, configs configurationReader, found device.Device, retainRaw bool) (workflow.Loaded, bootstrap.Platform, error) {
	var empty workflow.Loaded
	selectedVendor, _ := netconnector.FirewallVendor(found.Platform)
	o.vendor = selectedVendor.String()
	o.device.host = found.Mgmt.String()
	p, err := o.platform(ctx)
	if err != nil {
		return empty, p, err
	}
	mode := o.read.Mode()
	started := time.Now()
	publication := newEnvironmentPublication(o.profile, found)
	if err := publication.BeforeRead(ctx, mode); err != nil {
		return empty, p, &evidenceReadError{err, &readEvidence{Device: found.ID, Environment: o.profile.Name,
			View: found.Labels["view"], Source: cache.SourceUnavailable, Failure: failure.CodeUnconfirmed}}
	}
	defer func() { _ = publication.Close() }()
	var obs archive.Observation
	var probes netconnector.SessionEvidence
	if reader, ok := configs.(evidenceConfigurationReader); mode == cache.ModeLive && ok {
		obs, probes, err = reader.ReadWithEvidence(ctx, found, p.HAStateCommand, p.HARole, o.deviceDNS)
	} else {
		obs, err = configs.Read(ctx, found, mode)
	}
	row := publication.readEvidence(obs, err)
	if err == nil {
		err = row.bindRead(obs, found, o.deps.Now(), mode == cache.ModeLive)
	}
	o.stage(ctx, "read", started, err, slog.String("device_id", found.ID), slog.Bool("cache_hit", obs.Cached))
	if err != nil {
		return empty, p, &evidenceReadError{err, row}
	}
	if obs.RefreshError != nil && row.Source == cache.SourceFallback {
		fmt.Fprintf(o.deps.Stderr, "设备 %s 刷新失败（%s），使用 %s 的缓存\n", found.Label(), row.Failure, obs.RecordedAt)
	} else if obs.RefreshError != nil {
		fmt.Fprintf(o.deps.Stderr, "设备 %s 已取得配置，本次采集部分失败（%s）\n", found.Label(), row.Failure)
	}
	o.evidence = row
	loaded, p, parseErr := o.parseObservation(ctx, p, obs, row)
	if parseErr != nil {
		if !retainRaw || ctx.Err() != nil {
			return empty, p, parseErr
		}
		// A successful physical read is usable acquisition evidence even when
		// the single-policy parser cannot interpret its scope.
		loaded = workflow.Loaded{Raw: obs.Text, Host: found.Mgmt.String()}
	}
	o.bindProbes(&loaded, p, probes, row)
	publication.DNS = row.DeviceDNS
	persistence, checkErr := publication.CheckRead(ctx, obs, err)
	if checkErr != nil {
		row.Failure = failure.CodeUnconfirmed
		return empty, p, &evidenceReadError{checkErr, row}
	}
	if o.searchStoredDNS && obs.Cached && loaded.Firewall != nil {
		if err := publication.restoreDeviceDNS(ctx, row, &loaded); err != nil {
			return empty, p, &evidenceReadError{err, row}
		}
	}
	if persistence != "" && persistence != deploy.Confirmed && persistence != deploy.Skipped {
		row.Persistence = string(persistence)
		loaded.Evidence.Persistence = row.Persistence
		if !o.json {
			fmt.Fprintln(o.deps.Stderr, "设备运行配置已回读；上次变更的持久化尚未确认。")
		}
	}
	return loaded, p, nil
}

func (p *environmentPublication) readEvidence(obs archive.Observation, err error) *readEvidence {
	row := &readEvidence{identity: p.Member(), Observation: configuration.Observation{Observation: obs}, Environment: p.Name(), Device: p.Member().ID,
		View: p.Member().Labels["view"], Source: cache.SourceUnavailable, Failure: failure.Primary(errors.Join(err, obs.RefreshError))}
	row.Text = ""
	if obs.Receipt != nil {
		row.Source = obs.Receipt.Source
	} else if err != nil {
		row.Receipt = &cache.Receipt{Device: p.Member(), Source: cache.SourceUnavailable, Failure: row.Failure, Dimensions: []cache.DimensionReceipt{{Dimension: "configuration", Status: evidence.StatusFailed, Source: cache.SourceUnavailable}}}
	}
	return row
}

func (o *options) parseObservation(ctx context.Context, p bootstrap.Platform, obs archive.Observation, row *readEvidence) (workflow.Loaded, bootstrap.Platform, error) {
	var err error
	observedVendor, zone := bootstrap.IdentifyConfig(obs.Text)
	if observedVendor.Valid() && observedVendor != p.Vendor {
		row.Failure = failure.CodeInvalid
		return workflow.Loaded{}, p, &evidenceReadError{fmt.Errorf("设备清单厂商 %s 与读取的配置 %s 不一致", p.Vendor, observedVendor), row}
	}
	if o.timezoneDefault && zone != "" {
		p, err = platformFor(p.Vendor, zone, p.ServiceOverrides)
		if err != nil {
			row.Failure = failure.CodeInvalid
			return workflow.Loaded{}, p, &evidenceReadError{err, row}
		}
	}
	src := workflow.Source{Platform: p, Host: o.device.host, Now: func() time.Time { return obs.RecordedAt }}
	loaded, err := o.parseSource(ctx, src, obs.Text, o.effectiveZone(zone))
	if err != nil {
		row.Failure = failure.CodeInvalid
		return workflow.Loaded{}, p, &evidenceReadError{err, row}
	}
	row.ModelFingerprint = loaded.Firewall.Fingerprint()
	if obs.Cached {
		loaded.Evidence.Source = "archive"
		if row.TimeBasis == "archive" {
			loaded.Evidence.CollectedAt = time.Time{}
		}
	}
	return loaded, p, nil
}

func (o *options) writeReadResult(cmd *cobra.Command, v any) error {
	if len(o.fleetEvidence) > 0 {
		return writeResult(cmd, v, o.fleetEvidence)
	}
	if o.evidence == nil {
		return writeJSON(cmd, v)
	}
	return writeResult(cmd, v, []*readEvidence{o.evidence})
}

// evidenceReadError retains acquisition evidence even when there is no query result.
type evidenceReadError struct {
	cause     error
	freshness *readEvidence
}

func (e *evidenceReadError) Error() string { return e.cause.Error() }
func (e *evidenceReadError) Unwrap() error { return e.cause }
