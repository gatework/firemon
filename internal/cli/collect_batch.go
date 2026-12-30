package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/gatework/firemon/adapter/netconnector"
	nboot "github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/collection"
	"github.com/gatework/netops/v2/operator"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/configuration"
	"github.com/gatework/firemon/inventory"

	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/evidence"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/environment"
	"github.com/gatework/netops/v2/term"
)

type collectedMember struct {
	observation readEvidence
	file        backup.FileReceipt
	model       *summary
	diagnostics string
}

func (o *options) admitCollection(cmd *cobra.Command, targets int) (context.Context, *nboot.ResolvedCollection, func(), error) {
	ctx := cmd.Context()
	profile := o.fleetProfile()
	if profile == nil || profile.Paths.Dir == "" {
		return ctx, nil, func() {}, nil
	}
	policy, err := o.collectionPolicy(cmd, targets)
	if err != nil {
		return ctx, nil, nil, err
	}
	o.collectParallel = policy.Parallel
	limited, finish, err := nboot.BeginCollection(ctx, profile, "firemon", "firemon", o.collectParallel)
	if err != nil {
		return ctx, nil, nil, err
	}
	if o.deps.Environ["GATEWORK_SERVICE_LIMITS"] != "1" {
		limited, err = netconnector.LocalCollection(limited, o.collectParallel)
		if err != nil {
			finish()
			return ctx, nil, nil, err
		}
	}
	return limited, &policy, finish, nil
}

func (o *options) collectionPolicy(cmd *cobra.Command, targets int) (nboot.ResolvedCollection, error) {
	explicit := 0
	if cmd.Flags().Changed("parallel") {
		explicit = o.collectParallel
	}
	policy, err := o.fleetProfile().ResolveCollection("firemon", explicit)
	if err != nil {
		return policy, err
	}
	policy.Limit(operator.LimitParallel(cmd.Context(), policy.Parallel, policy.ModuleParallel), "caller")
	policy.Limit(targets, "targets")
	return policy, nil
}

func (o *options) collectionTargets(devices []device.Device) []device.Device {
	expected := slices.Clone(devices)
	for _, d := range o.expectedDevices {
		if !slices.ContainsFunc(expected, func(member device.Device) bool { return member.Mgmt == d.Mgmt }) {
			expected = append(expected, d)
		}
	}
	return expected
}

// collectBatch writes only the current live observations to the run directory.
// Each worker owns its CLI options and its diagnostics until batch.Run returns.
func (o *options) collectBatch(cmd *cobra.Command, configs configurationReader, devices []device.Device) (stageErr error) {
	stageStart := time.Now()
	defer func() { o.stage(cmd.Context(), "collect", stageStart, stageErr) }()
	ctx := cmd.Context()
	if err := collection.ValidateTargets(ctx, devices); err != nil {
		return err
	}
	ctx, concurrency, finish, err := o.admitCollection(cmd, len(devices))
	if err != nil {
		return err
	}
	defer finish()
	scope, err := o.acquisitionScope(ctx, o.collectionTargets(devices))
	if err != nil {
		return err
	}
	started := o.deps.Now()
	layout := o.deps.layout()
	batches := o.collectDir
	if layout.Managed() {
		batches = layout.Paths(o.environmentName).Batches()
	}
	st, err := store.NewBatch(batches, started)
	if err != nil {
		return err
	}
	if err := backup.Begin(ctx, st, devices); err != nil {
		return err
	}
	progress := term.NewBatchProgress(ctx, cmd.ErrOrStderr(), o.deps.Environ["TERM"] == "dumb")
	rep, runErr := o.readMembers(ctx, configs, devices, st, progress)
	progress.Close()
	if len(rep.Results) == 0 {
		return errors.Join(runErr, progress.Err())
	}
	report := o.collectionReport(rep, st.Root())
	// Record failed and unstarted targets even when the operator interrupted the batch.
	persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := backup.Finish(persist, st, report.files); err != nil {
		return errors.Join(runErr, progress.Err(), fmt.Errorf("保存快照清单 %s：%w", term.SingleLine(st.Root()), err))
	}
	if root := layout.DatabaseTarget(layout.EnvironmentName(o.fleetProfile())); root != "" {
		report.ID, err = environment.PublishBackup(netconnector.VersionContext(persist), root, layout.EnvironmentName(o.fleetProfile()), "firemon", st.Root(), started, o.deps.Now())
	}
	if ctx.Err() == nil {
		err = errors.Join(err, o.sealBatch(ctx, scope, rep, report))
	}
	if layout.Managed() {
		if err == nil && runErr == nil && ctx.Err() == nil && !rep.Failed() {
			err = store.PublishBatchLink(persist, layout.Paths(o.environmentName).Collections(), store.LatestDir("."), st.Root())
		}
		if cmd.Flags().Changed("output") {
			err = errors.Join(err, report.export(persist, o.collectDir, started, devices))
		}
	}
	concurrency.Observe(ctx)
	report.Concurrency = concurrency
	outputErr := report.print(cmd, o.json)
	if err := errors.Join(err, runErr, outputErr, progress.Err()); err != nil {
		return err
	}
	if rep.Failed() {
		return errCollectIncomplete
	}
	return nil
}

func (o *options) readMembers(ctx context.Context, configs configurationReader, devices []device.Device, st *store.Store, progress *term.BatchProgress) (batch.Report[collectedMember], error) {
	progress.Begin("采集快照", len(devices))
	return batch.Run(ctx, devices, batch.Options[collectedMember]{
		Workers: o.collectParallel,
		Events: batch.Events[collectedMember]{
			Started:  func(d device.Device) { progress.Start(d.Mgmt) },
			Finished: func(r batch.Result[collectedMember]) { progress.Finish(r.Device.Mgmt, r.State == batch.StateSucceeded) },
		},
		Task: func(ctx context.Context, d device.Device) (collectedMember, error) {
			return o.collectMember(ctx, configs, d, st, o.json && len(devices) == 1)
		},
	})
}

func (o *options) sealBatch(ctx context.Context, scope configuration.Scope, rep batch.Report[collectedMember], report *collectionReport) error {
	observations := make(map[string]configuration.Observation, len(scope.Targets))
	for _, r := range rep.Results {
		if r.State == batch.StateSucceeded {
			observations[r.Device.ID] = r.Value.observation.Observation
		}
	}
	profile := o.fleetProfile()
	archive := configuration.NewArchive(*profile)
	archive.Now = o.deps.Now
	fixed, err := archive.SealCollection(ctx, configuration.ImportRequest{Directory: report.Path, Scope: scope}, observations)
	if err != nil {
		return err
	}
	report.Snapshot = fixed.ID
	evidence.Published(ctx, "firemon", "snapshot_id", fixed.ID)
	report.Gaps = fixed.Gaps
	for _, gap := range fixed.Inventory.CoverageGaps() {
		if gap.Reason == inventory.UnconfirmedHARole {
			report.Gaps = append(report.Gaps, gap)
		}
	}
	return nil
}

// export copies verified members only. The database and latest view always
// reference the managed batch, even if the export fails or is later removed.
func (r *collectionReport) export(ctx context.Context, destination string, started time.Time, devices []device.Device) error {
	dst, err := store.NewBatch(destination, started)
	if err != nil {
		return err
	}
	if err := backup.Begin(ctx, dst, devices); err != nil {
		return err
	}
	for _, row := range r.files {
		if row.Status != "backed_up" {
			continue
		}
		if row.Identity == nil {
			return backup.ErrIntegrity
		}
		body, err := backup.ReadTarget(ctx, r.Path, *row.Identity, row.Digest)
		if err != nil {
			return err
		}
		if _, err := dst.Write(ctx, row.File, []byte(body)); err != nil {
			return err
		}
	}
	if err := backup.Finish(ctx, dst, r.files); err != nil {
		return err
	}
	r.Path = dst.Root()
	return nil
}

func (o *options) collectMember(ctx context.Context, configs configurationReader, d device.Device, st *store.Store, wantSummary bool) (collectedMember, error) {
	var diagnostics strings.Builder
	deps := *o.deps
	deps.Stderr = &diagnostics
	reader := *o
	reader.deps, reader.profile, reader.read.Live = &deps, o.fleetProfile(), true
	loaded, _, err := reader.loadConfiguration(ctx, configs, d, true)
	row := collectedMember{diagnostics: diagnostics.String()}
	if read, ok := errors.AsType[*evidenceReadError](err); ok {
		row.observation = *read.freshness
	} else if reader.evidence != nil {
		row.observation = *reader.evidence
	} else {
		row.observation = readEvidence{Device: d.ID, Environment: reader.profile.Name, Source: cache.SourceUnavailable}
	}
	if err != nil {
		return row, err
	}
	persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	obs := row.observation.Observation
	obs.Text = loaded.Raw
	row.file, err = obs.Save(persist, st, d, o.deps.Now())
	if err != nil {
		return row, err
	}
	if wantSummary && loaded.Firewall != nil {
		model := summarize(loaded)
		row.model = &model
	}
	return row, nil
}

// The single-device JSON result retains the ordinary configuration summary.
type collectionReport struct {
	*summary
	Concurrency *nboot.ResolvedCollection `json:"concurrency,omitempty"`

	Gaps      []configuration.Gap `json:"gaps,omitempty"`
	ID        string              `json:"collection_id,omitempty"`
	Snapshot  string              `json:"snapshot_id,omitempty"`
	Path      string              `json:"path"`
	Collected int                 `json:"collected"`
	Failed    int                 `json:"failed"`
	Skipped   int                 `json:"skipped,omitempty"`

	rows         []readEvidence
	files        []backup.FileReceipt
	diagnostics  strings.Builder
	missingCreds bool
}

func (o *options) collectionReport(rep batch.Report[collectedMember], path string) *collectionReport {
	report := &collectionReport{Path: path}
	messages := term.Chinese()
	for _, r := range rep.Results {
		m := r.Value
		f := m.file
		report.diagnostics.WriteString(m.diagnostics)
		switch r.State {
		case batch.StateSucceeded:
			report.Collected++
			report.summary = m.model
		case batch.StateFailed:
			report.Failed++
			m.observation.Failure = cmp.Or(m.observation.Failure, failure.Primary(r.Err))
			reason := messages.Text(string(m.observation.Failure))
			if m.observation.Failure == failure.CodeNoCreds {
				report.missingCreds = true
			}
			fmt.Fprintf(&report.diagnostics, "%s 采集失败：%s\n", term.SingleLine(r.Device.Label()), reason)
		case batch.StateSkipped:
			report.Skipped++
			m.observation = readEvidence{Device: r.Device.ID, Environment: o.fleetProfile().Name, Source: cache.SourceUnavailable, Failure: failure.CodeCancelled}
		}
		if r.State != batch.StateSucceeded {
			f = backup.FileReceipt{Selection: backup.Target(r.Device), Status: string(r.State), Code: string(m.observation.Failure)}
		}
		report.rows = append(report.rows, m.observation)
		report.files = append(report.files, f)
	}
	return report
}

func (r *collectionReport) print(cmd *cobra.Command, json bool) error {
	diag := &printer{w: cmd.ErrOrStderr()}
	diag.f("%s", r.diagnostics.String())
	if r.missingCreds {
		diag.f("请在环境变量或凭据文件中设置 NC_DEVICE_USERNAME 和 NC_DEVICE_PASSWORD。\n")
	}
	if json {
		if len(r.rows) == 1 && r.summary == nil && r.Collected == 0 {
			// A failed single-device read has no configuration summary.
			r.rows[0].SnapshotDir = r.Path
			return errors.Join(diag.err, writeResult(cmd, nil, r.rows))
		}
		return errors.Join(diag.err, writeResult(cmd, r, r.rows))
	}
	out := &printer{w: cmd.OutOrStdout()}
	out.f("采集完成：%d 台成功，%d 台失败", r.Collected, r.Failed)
	if r.Skipped > 0 {
		out.f("，%d 台未开始", r.Skipped)
	}
	if r.Snapshot != "" {
		out.f("\n固定快照 %s", r.Snapshot)
	}
	out.f("\n快照目录 %s\n", term.SingleLine(r.Path))
	return errors.Join(diag.err, out.err)
}
