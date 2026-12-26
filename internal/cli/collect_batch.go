package cli

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/gatework/firemon/configuration"
	"github.com/gatework/firemon/inventory"

	"github.com/gatework/netops/batch"
	"github.com/gatework/netops/cache"
	"github.com/gatework/netops/device"
	"github.com/gatework/netops/failure"
	"github.com/gatework/netops/store"
	"github.com/gatework/netops/store/backup"
	"github.com/gatework/netops/store/environment"
	"github.com/gatework/netops/term"
)

type collectedMember struct {
	observation readEvidence
	file        backup.FileReceipt
	model       *summary
	diagnostics string
}

// collectBatch writes only the current live observations to the run directory.
// Each worker owns its CLI options and its diagnostics until batch.Run returns.
func (o *options) collectBatch(cmd *cobra.Command, configs configurationReader, devices []device.Device) error {
	ctx := cmd.Context()
	expected := slices.Clone(devices)
	for _, d := range o.expectedDevices {
		if !slices.ContainsFunc(expected, func(member device.Device) bool { return member.Mgmt == d.Mgmt }) {
			expected = append(expected, d)
		}
	}
	scope, err := o.acquisitionScope(expected)
	if err != nil {
		return err
	}
	started := o.deps.Now()
	st, err := store.NewBatch(o.collectDir, started)
	if err != nil {
		return err
	}
	if err := backup.Begin(ctx, st, devices); err != nil {
		return err
	}
	progress := term.NewBatchProgress(ctx, cmd.ErrOrStderr(), o.deps.Environ["TERM"] == "dumb")
	progress.Begin("采集快照", len(devices))
	rep, runErr := batch.Run(ctx, devices, batch.Options[collectedMember]{
		Workers: o.collectParallel,
		Events: batch.Events[collectedMember]{
			Started:  func(d device.Device) { progress.Start(d.Mgmt) },
			Finished: func(r batch.Result[collectedMember]) { progress.Finish(r.Device.Mgmt, r.State == batch.StateSucceeded) },
		},
		Task: func(ctx context.Context, d device.Device) (collectedMember, error) {
			return o.collectMember(ctx, configs, d, st, o.json && len(devices) == 1)
		},
	})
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
	layout := o.deps.layout()
	if root := layout.DataRoot(); root != "" {
		report.ID, err = environment.PublishBackup(persist, root, layout.EnvironmentName(o.fleetProfile()), "firemon", st.Root(), started, o.deps.Now())
	}
	if ctx.Err() == nil {
		observations := make(map[string]readEvidence, len(scope.Targets))
		for _, r := range rep.Results {
			if r.State == batch.StateSucceeded {
				observations[r.Device.ID] = r.Value.observation
			}
		}
		for i := range scope.Targets {
			target := &scope.Targets[i]
			row := observations[target.Device.ID]
			target.HA, target.DeviceDNS = row.HA, row.DeviceDNS
		}
		profile := o.fleetProfile()
		fixed, pinErr := (configuration.Archive{CacheDir: profile.CacheDir, Environment: profile.Name, Now: o.deps.Now}).SealCollection(ctx, configuration.ImportRequest{Directory: st.Root(), Scope: scope})
		if pinErr != nil {
			err = errors.Join(err, pinErr)
		} else {
			report.Snapshot = fixed.ID
			report.Gaps = fixed.Gaps
			for _, gap := range fixed.Inventory.CoverageGaps() {
				if gap.Reason == inventory.UnconfirmedHARole {
					report.Gaps = append(report.Gaps, gap)
				}
			}
		}
	}
	outputErr := report.print(cmd, o.json)
	if err := errors.Join(err, runErr, outputErr, progress.Err()); err != nil {
		return err
	}
	if rep.Failed() {
		return errCollectIncomplete
	}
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
	if err = errors.Join(err, reader.readErr); err != nil {
		return row, err
	}
	if row.observation.Source != cache.SourceCollected || loaded.Raw == "" || row.observation.RecordedAt.IsZero() {
		return row, failure.New(failure.CodeUnconfirmed, "未取得本次运行配置")
	}
	persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	row.file, err = backup.Save(persist, st, d, []byte(loaded.Raw), row.observation.RecordedAt, cache.SourceCollected)
	if err != nil {
		return row, failure.Wrap(failure.CodeStorage, "保存本次配置快照", err)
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
