package configuration

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"github.com/gatework/netops/v2/batch"
	"github.com/gatework/netops/v2/bootstrap"
	"github.com/gatework/netops/v2/cache"
	"github.com/gatework/netops/v2/device"
	"github.com/gatework/netops/v2/failure"
	"github.com/gatework/netops/v2/store"
	"github.com/gatework/netops/v2/store/backup"
	"github.com/gatework/netops/v2/store/disk"
)

// Reader returns the configuration and optional probes of one session.
// The caller owns the connection and its credentials.
type Reader interface {
	Read(ctx context.Context, target device.Device, mode cache.Mode) (Observation, error)
}

// CollectionRequest defines physical targets and the maximum concurrent reads.
// With BackupRoot, the standard NetOps backup is also retained in a dated
// directory. Without it, only the immutable set is retained.
type CollectionRequest struct {
	Scope      Scope
	Parallel   int
	BackupRoot string
}

type collectedMember struct {
	receipt     backup.FileReceipt
	observation Observation
}

// Collect requests fresh running configurations and publishes one fixed set.
// An unavailable device remains on the roster. Cancellation stops publication.
func Collect(ctx context.Context, a Archive, req CollectionRequest, reader Reader) (*SnapshotSet, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := a.check(); err != nil {
		return nil, err
	}
	if reader == nil || len(req.Scope.Targets) == 0 {
		return nil, errors.New("configuration: collection requires a reader and explicit targets")
	}
	scope, err := req.Scope.normalized()
	if err != nil {
		return nil, err
	}
	root := req.BackupRoot
	if root == "" {
		var tmp string
		if paths, pathErr := a.Paths.Module("firemon"); pathErr == nil {
			tmp = filepath.Join(paths.Run(), "tmp")
			if err = bootstrap.CheckManagedPath(paths.Dir, tmp); err != nil {
				return nil, err
			}
			if err = disk.PrepareDir(tmp); err != nil {
				return nil, err
			}
		}
		root, err = os.MkdirTemp(tmp, "firemon-collect-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(root)
	}
	st, err := store.NewBatch(root, a.now())
	if err != nil {
		return nil, err
	}
	devices := make([]device.Device, len(scope.Targets))
	for i, t := range scope.Targets {
		devices[i] = t.Device
	}
	if err := backup.Begin(ctx, st, devices); err != nil {
		return nil, err
	}
	rep, runErr := batch.Run(ctx, devices, batch.Options[collectedMember]{Workers: req.Parallel, Task: func(ctx context.Context, d device.Device) (collectedMember, error) {
		obs, err := reader.Read(ctx, d, cache.ModeLive)
		if err != nil {
			return collectedMember{}, err
		}
		row, err := obs.Save(ctx, st, d, a.now())
		obs.Text = ""
		return collectedMember{receipt: row, observation: obs}, err
	}})
	if runErr != nil && (len(rep.Results) == 0 || req.BackupRoot == "") {
		return nil, runErr
	}
	return a.finishCollection(ctx, st, req.Scope, rep, runErr)
}

func (a Archive) finishCollection(ctx context.Context, st *store.Store, scope Scope, rep batch.Report[collectedMember], runErr error) (*SnapshotSet, error) {
	rows := make([]backup.FileReceipt, 0, len(rep.Results))
	observations := make(map[string]Observation, len(rep.Results))
	for _, r := range rep.Results {
		row := r.Value.receipt
		if r.State != batch.StateSucceeded {
			row = backup.FileReceipt{Selection: backup.Target(r.Device), Status: string(r.State), Code: string(failure.Primary(r.Err))}
		} else {
			observations[r.Device.ID] = r.Value.observation
		}
		rows = append(rows, row)
	}
	// A retained batch must account for failed and unstarted members even
	// after cancellation. Only the terminal receipt outlives the request.
	persist, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := errors.Join(runErr, backup.Finish(persist, st, rows)); err != nil {
		return nil, err
	}
	return a.SealCollection(ctx, ImportRequest{Directory: st.Root(), Scope: scope}, observations)
}

// SealCollection publishes a completed NetOps collection with its original
// observation times. Imported files without collection receipts use Import.
// The observations are keyed by device ID and checked against the saved bytes.
func (a Archive) SealCollection(ctx context.Context, req ImportRequest, observations map[string]Observation) (*SnapshotSet, error) {
	req.observations = observations
	return a.importDirectory(ctx, req, "collect")
}
